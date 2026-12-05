"""Minimal P4Runtime client for BMv2 simple_switch_grpc (no p4runtime-shell needed).

Enough of P4Runtime to drive the closed loop in this project:
  * master-arbitration handshake,
  * SetForwardingPipelineConfig (push the compiled program),
  * insert / delete an exact-match entry in `mitigation_table`.

    from p4runtime_lib import P4RuntimeSwitch
    sw = P4RuntimeSwitch("127.0.0.1:50051", device_id=1,
                         p4info="build/v2/int_ddos_v2.p4info.txtpb",
                         bmv2_json="build/v2/int_ddos_v2.json")
    sw.master_arbitration(); sw.install_pipeline()
    sw.add_mitigation("198.18.0.5", "10.0.2.2")
"""
import queue
import threading

import grpc
from google.protobuf import text_format
from p4.config.v1 import p4info_pb2
from p4.v1 import p4runtime_pb2, p4runtime_pb2_grpc


def _ip2bytes(ip):
    return bytes(int(o) for o in ip.split("."))


class P4RuntimeSwitch:
    def __init__(self, addr, device_id, p4info, bmv2_json=None):
        self.addr = addr
        self.device_id = device_id
        self.election_id = p4runtime_pb2.Uint128(high=0, low=1)
        self.channel = grpc.insecure_channel(addr)
        self.stub = p4runtime_pb2_grpc.P4RuntimeStub(self.channel)
        self.p4info = p4info_pb2.P4Info()
        with open(p4info) as f:
            text_format.Merge(f.read(), self.p4info)
        self.bmv2_json = bmv2_json
        self._stream_out = queue.Queue()
        self._stream = self.stub.StreamChannel(iter(self._out()))

    # -- stream plumbing for arbitration --
    def _out(self):
        while True:
            msg = self._stream_out.get()
            if msg is None:
                return
            yield msg

    def master_arbitration(self):
        req = p4runtime_pb2.StreamMessageRequest()
        req.arbitration.device_id = self.device_id
        req.arbitration.election_id.CopyFrom(self.election_id)
        self._stream_out.put(req)
        for resp in self._stream:                     # wait for the update
            if resp.HasField("arbitration"):
                return resp.arbitration.status.code    # 0 = OK, is master

    # -- id lookups from P4Info --
    def _table_id(self, name):
        for t in self.p4info.tables:
            if t.preamble.name.endswith(name):
                return t.preamble.id
        raise KeyError(name)

    def _action_id(self, name):
        for a in self.p4info.actions:
            if a.preamble.name.endswith(name):
                return a.preamble.id
        raise KeyError(name)

    def _field_id(self, table_name, field_name):
        for t in self.p4info.tables:
            if t.preamble.name.endswith(table_name):
                for m in t.match_fields:
                    if m.name == field_name:
                        return m.id
        raise KeyError(f"{table_name}.{field_name}")

    def install_pipeline(self):
        req = p4runtime_pb2.SetForwardingPipelineConfigRequest()
        req.device_id = self.device_id
        req.election_id.CopyFrom(self.election_id)
        req.action = p4runtime_pb2.SetForwardingPipelineConfigRequest.VERIFY_AND_COMMIT
        req.config.p4info.CopyFrom(self.p4info)
        with open(self.bmv2_json, "rb") as f:
            req.config.p4_device_config = f.read()
        self.stub.SetForwardingPipelineConfig(req)

    def _mitigation_entry(self, src_ip, dst_ip):
        e = p4runtime_pb2.TableEntry()
        e.table_id = self._table_id("mitigation_table")
        e.action.action.action_id = self._action_id("mitigate_drop")
        for fname, ip in (("hdr.ipv4.srcAddr", src_ip), ("hdr.ipv4.dstAddr", dst_ip)):
            m = e.match.add()
            m.field_id = self._field_id("mitigation_table", fname)
            m.exact.value = _ip2bytes(ip)
        return e

    def _write(self, entry, op):
        req = p4runtime_pb2.WriteRequest()
        req.device_id = self.device_id
        req.election_id.CopyFrom(self.election_id)
        u = req.updates.add()
        u.type = op
        u.entity.table_entry.CopyFrom(entry)
        self.stub.Write(req)

    def add_mitigation(self, src_ip, dst_ip):
        self._write(self._mitigation_entry(src_ip, dst_ip), p4runtime_pb2.Update.INSERT)

    def del_mitigation(self, src_ip, dst_ip):
        self._write(self._mitigation_entry(src_ip, dst_ip), p4runtime_pb2.Update.DELETE)

    def close(self):
        self._stream_out.put(None)
        self.channel.close()
