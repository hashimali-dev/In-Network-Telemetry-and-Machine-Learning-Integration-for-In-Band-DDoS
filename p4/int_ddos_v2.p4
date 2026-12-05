/* int_ddos_v2.p4 -- working INT source/transit/sink for BMv2 (v1model).
 *
 * Fixes over int_ddos.p4 (original), each verified on a live BMv2:
 *   1. The parser now parses the INT shim and the per-hop metadata stack,
 *      so transit and sink switches see what upstream hops added.
 *   2. The sink is implemented: it mirrors (I2E clone) the INT-carrying
 *      packet to the collector port as a telemetry report, then strips all
 *      INT headers so the receiving host gets the original packet.
 *   3. INT insertion sets ipv4.protocol = IP_PROTO_INT (the original
 *      protocol is kept in the shim) and keeps ipv4.totalLen consistent at
 *      every hop; the sink restores both. Previously hosts received
 *      corrupted packets.
 *   4. Per-hop metadata is pushed in egress, where v1model exposes queue
 *      depth and queueing delay (enq_qdepth was read in ingress, i.e. 0).
 *
 * Wire format (between IPv4 and L4, only inside the INT domain):
 *   int_shim_t  6 bytes
 *   int_md_t   21 bytes per hop, newest hop first (top of stack)
 *
 * Roles are per port, configured by the control plane:
 *   int_edge_ingress (ingress_port is host-facing) -> INT source
 *   int_edge_egress  (egress_spec  is host-facing) -> INT sink
 * Every INT-enabled switch on the path adds one int_md_t entry.
 */
#include <core.p4>
#include <v1model.p4>

const bit<16> TYPE_IPV4    = 0x0800;
const bit<8>  IP_PROTO_TCP = 6;
const bit<8>  IP_PROTO_UDP = 17;
const bit<8>  IP_PROTO_INT = 253;   /* RFC 3692 experimental, lab use */

#define MAX_HOPS 6
const bit<16> INT_SHIM_BYTES = 6;
const bit<16> INT_MD_BYTES   = 21;

const bit<32> REPORT_MIRROR_SESSION = 500;   /* mirroring_add 500 <collector port> */
const bit<32> REPORT_TRUNC_BYTES    = 200;   /* eth+ip+shim+6 hops+tcp fits */

const bit<32> PKT_INSTANCE_TYPE_NORMAL         = 0;
const bit<32> PKT_INSTANCE_TYPE_INGRESS_CLONE  = 1;

/* ----------------------------- Headers --------------------------------- */
header ethernet_t {
    bit<48> dstAddr;
    bit<48> srcAddr;
    bit<16> etherType;
}

header ipv4_t {
    bit<4>  version;
    bit<4>  ihl;
    bit<8>  diffserv;
    bit<16> totalLen;
    bit<16> identification;
    bit<3>  flags;
    bit<13> fragOffset;
    bit<8>  ttl;
    bit<8>  protocol;
    bit<16> hdrChecksum;
    bit<32> srcAddr;
    bit<32> dstAddr;
}

header tcp_t {
    bit<16> srcPort;
    bit<16> dstPort;
    bit<32> seqNo;
    bit<32> ackNo;
    bit<4>  dataOffset;
    bit<3>  res;
    bit<9>  flags;      /* NS CWR ECE URG ACK PSH RST SYN FIN */
    bit<16> window;
    bit<16> checksum;
    bit<16> urgentPtr;
}

header udp_t {
    bit<16> srcPort;
    bit<16> dstPort;
    bit<16> length;
    bit<16> checksum;
}

header int_shim_t {
    bit<8>  int_type;     /* 1 = hop-by-hop INT                         */
    bit<8>  hop_count;    /* int_md_t entries that follow               */
    bit<8>  next_proto;   /* original ipv4.protocol, restored at sink   */
    bit<8>  max_hops;
    bit<16> reserved;
}

header int_md_t {
    bit<32> switch_id;
    bit<48> ingress_ts;   /* ingress_global_timestamp, microseconds     */
    bit<48> egress_ts;    /* egress_global_timestamp, microseconds      */
    bit<16> queue_len;    /* enq_qdepth, packets                        */
    bit<16> queue_delay;  /* deq_timedelta, microseconds (saturating)   */
    bit<8>  egress_port;
}

struct headers {
    ethernet_t          ethernet;
    ipv4_t              ipv4;
    int_shim_t          int_shim;
    int_md_t[MAX_HOPS]  int_md;
    tcp_t               tcp;
    udp_t               udp;
}

struct metadata {
    bit<8>  md_remaining;   /* parser loop counter */
    bit<1>  is_sink;
    bit<32> switch_id;
    /* BMv2 zeroes ingress_global_timestamp on I2E clones, so the sink's
     * report clone carries the ingress timestamp in preserved metadata. */
    @field_list(1)
    bit<48> ingress_ts;
}

/* ----------------------------- Parser ---------------------------------- */
parser MyParser(packet_in packet,
                out headers hdr,
                inout metadata meta,
                inout standard_metadata_t standard_metadata) {

    state start {
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            TYPE_IPV4: parse_ipv4;
            default:   accept;
        }
    }

    state parse_ipv4 {
        packet.extract(hdr.ipv4);
        transition select(hdr.ipv4.protocol) {
            IP_PROTO_INT: parse_int_shim;
            IP_PROTO_TCP: parse_tcp;
            IP_PROTO_UDP: parse_udp;
            default:      accept;
        }
    }

    state parse_int_shim {
        packet.extract(hdr.int_shim);
        meta.md_remaining = hdr.int_shim.hop_count;
        transition select(meta.md_remaining) {
            0:       parse_inner_l4;
            default: parse_int_md;
        }
    }

    state parse_int_md {
        packet.extract(hdr.int_md.next);
        meta.md_remaining = meta.md_remaining - 1;
        transition select(meta.md_remaining) {
            0:       parse_inner_l4;
            default: parse_int_md;
        }
    }

    state parse_inner_l4 {
        transition select(hdr.int_shim.next_proto) {
            IP_PROTO_TCP: parse_tcp;
            IP_PROTO_UDP: parse_udp;
            default:      accept;
        }
    }

    state parse_tcp {
        packet.extract(hdr.tcp);
        transition accept;
    }

    state parse_udp {
        packet.extract(hdr.udp);
        transition accept;
    }
}

control MyVerifyChecksum(inout headers hdr, inout metadata meta) {
    apply { }
}

/* ----------------------------- Ingress --------------------------------- */
control MyIngress(inout headers hdr,
                  inout metadata meta,
                  inout standard_metadata_t standard_metadata) {

    action drop() { mark_to_drop(standard_metadata); }

    action ipv4_forward(bit<48> dstAddr, bit<9> port) {
        standard_metadata.egress_spec = port;
        hdr.ethernet.srcAddr = hdr.ethernet.dstAddr;
        hdr.ethernet.dstAddr = dstAddr;
        hdr.ipv4.ttl = hdr.ipv4.ttl - 1;
    }

    table ipv4_lpm {
        key = { hdr.ipv4.dstAddr : lpm; }
        actions = { ipv4_forward; drop; NoAction; }
        size = 1024;
        default_action = drop();
    }

    /* Populated at run time by the ML pipeline through P4Runtime. */
    action mitigate_drop() { mark_to_drop(standard_metadata); }

    table mitigation_table {
        key = {
            hdr.ipv4.srcAddr : exact;
            hdr.ipv4.dstAddr : exact;
        }
        actions = { mitigate_drop; NoAction; }
        default_action = NoAction();
        size = 4096;
    }

    action mark_int_edge() { }

    table int_edge_ingress {      /* host-facing ingress port -> INT source */
        key = { standard_metadata.ingress_port : exact; }
        actions = { mark_int_edge; NoAction; }
        default_action = NoAction();
        size = 64;
    }

    table int_edge_egress {       /* host-facing egress port -> INT sink */
        key = { standard_metadata.egress_spec : exact; }
        actions = { mark_int_edge; NoAction; }
        default_action = NoAction();
        size = 64;
    }

    apply {
        meta.ingress_ts = standard_metadata.ingress_global_timestamp;

        if (!hdr.ipv4.isValid()) {
            drop();
            return;
        }

        if (mitigation_table.apply().hit) {
            return;
        }

        ipv4_lpm.apply();

        /* INT source: first INT hop, insert the shim. */
        if (!hdr.int_shim.isValid() && int_edge_ingress.apply().hit) {
            hdr.int_shim.setValid();
            hdr.int_shim.int_type   = 1;
            hdr.int_shim.hop_count  = 0;
            hdr.int_shim.next_proto = hdr.ipv4.protocol;
            hdr.int_shim.max_hops   = MAX_HOPS;
            hdr.int_shim.reserved   = 0;
            hdr.ipv4.protocol = IP_PROTO_INT;
            hdr.ipv4.totalLen = hdr.ipv4.totalLen + INT_SHIM_BYTES;
        }
        /* INT sink: last INT hop. The I2E clone carries the packet as it
         * arrived (with every upstream hop's metadata); egress adds this
         * hop's entry and sends it to the collector port. */
        else if (hdr.int_shim.isValid() && int_edge_egress.apply().hit) {
            meta.is_sink = 1;
            clone_preserving_field_list(CloneType.I2E, REPORT_MIRROR_SESSION, 1);
        }
    }
}

/* ----------------------------- Egress ---------------------------------- */
control MyEgress(inout headers hdr,
                 inout metadata meta,
                 inout standard_metadata_t standard_metadata) {

    action set_switch_id(bit<32> switch_id) {
        meta.switch_id = switch_id;
    }

    table switch_id_cfg {         /* keyless: table_set_default switch_id_cfg set_switch_id <id> */
        actions = { set_switch_id; }
        default_action = set_switch_id(0);
    }

    action strip_int() {
        hdr.ipv4.protocol = hdr.int_shim.next_proto;
        hdr.ipv4.totalLen = hdr.ipv4.totalLen - INT_SHIM_BYTES
                            - ((bit<16>) hdr.int_shim.hop_count) * INT_MD_BYTES;
        hdr.int_shim.setInvalid();
        hdr.int_md[0].setInvalid();
        hdr.int_md[1].setInvalid();
        hdr.int_md[2].setInvalid();
        hdr.int_md[3].setInvalid();
        hdr.int_md[4].setInvalid();
        hdr.int_md[5].setInvalid();
    }

    apply {
        if (hdr.int_shim.isValid()) {
            if (standard_metadata.instance_type == PKT_INSTANCE_TYPE_NORMAL &&
                meta.is_sink == 1) {
                /* Original packet at the sink: deliver it without INT. */
                strip_int();
            } else {
                /* Source, transit, and the sink's report clone: add this hop. */
                if (hdr.int_shim.hop_count < MAX_HOPS) {
                    switch_id_cfg.apply();
                    bit<32> qdelay = standard_metadata.deq_timedelta;
                    if (qdelay > 32w0xFFFF) {
                        qdelay = 32w0xFFFF;
                    }
                    hdr.int_md.push_front(1);
                    hdr.int_md[0].setValid();
                    hdr.int_md[0].switch_id   = meta.switch_id;
                    hdr.int_md[0].ingress_ts  = meta.ingress_ts;
                    hdr.int_md[0].egress_ts   = standard_metadata.egress_global_timestamp;
                    hdr.int_md[0].queue_len   = (bit<16>) standard_metadata.enq_qdepth;
                    hdr.int_md[0].queue_delay = (bit<16>) qdelay;
                    hdr.int_md[0].egress_port = (bit<8>) standard_metadata.egress_port;
                    hdr.int_shim.hop_count = hdr.int_shim.hop_count + 1;
                    hdr.ipv4.totalLen = hdr.ipv4.totalLen + INT_MD_BYTES;
                }
                if (standard_metadata.instance_type == PKT_INSTANCE_TYPE_INGRESS_CLONE) {
                    truncate(REPORT_TRUNC_BYTES);
                }
            }
        }
    }
}

/* ------------------------- Checksum compute ---------------------------- */
control MyComputeChecksum(inout headers hdr, inout metadata meta) {
    apply {
        update_checksum(
            hdr.ipv4.isValid(),
            { hdr.ipv4.version, hdr.ipv4.ihl, hdr.ipv4.diffserv,
              hdr.ipv4.totalLen, hdr.ipv4.identification, hdr.ipv4.flags,
              hdr.ipv4.fragOffset, hdr.ipv4.ttl, hdr.ipv4.protocol,
              hdr.ipv4.srcAddr, hdr.ipv4.dstAddr },
            hdr.ipv4.hdrChecksum,
            HashAlgorithm.csum16);
    }
}

/* ----------------------------- Deparser -------------------------------- */
control MyDeparser(packet_out packet, in headers hdr) {
    apply {
        packet.emit(hdr.ethernet);
        packet.emit(hdr.ipv4);
        packet.emit(hdr.int_shim);
        packet.emit(hdr.int_md);
        packet.emit(hdr.tcp);
        packet.emit(hdr.udp);
    }
}

V1Switch(MyParser(), MyVerifyChecksum(), MyIngress(), MyEgress(),
         MyComputeChecksum(), MyDeparser()) main;
