# Labelling rules

* Report provenance: attack-induced if sent by an attack generator (h3 = role `attacker`, or a spoofed source,
  role `spoofed`) or by the victim to such a source; otherwise benign.
* Stage-1 window (0.5 s, per destination, >= 2 reports): attack if >= 50% of its reports are attack-induced;
  its type is the majority attack type of those reports.
* Stage-2 sequence (30 consecutive reports of one (src, dst, proto) flow, stride 30): majority class of its reports.
* Attack types: syn_flood, udp_flood, udp_reflect (reflection-style ports/sizes); mixed phases take the type of
  their flood.
