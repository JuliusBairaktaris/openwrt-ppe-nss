# PROGRESS: openwrt-ppe-nss#62 (worktree /home/juliu/nss-edma/wt-issue62)

Private working note (rule 10: hardware facts only from public sources - mainline
drivers/net/ethernet/qualcomm/ppe, ref-clo/qca-ssdk, ref-clo/nss-ppe, ref-nss-drv exports - and
our own device reads; nothing sealed read).

## Branches

- ppe-nss-issue62 (round 1, unchanged): e60914f0a53 qca_edma flow queues on host rings,
  8e7eb5b021b qca_ppe service code 17. Benched 2026-11-28 (bench-issue62.md): FAILED, frames of
  SC-17 entries still on CPU queues 0-3, queues 16-31 count 0, offload 0 and 1.
- ppe-nss-issue62-v2 (round 2, final, unbenched): e60914f0a53 unchanged + one commit replacing
  8e7eb5b021b ("qualcommax: qca_ppe: queue a CPU-port flow's frames where the host receives
  them"), which adds the service code's L2 entry and a shared admission group for the CPU
  port's third band.
- ppe-nss-issue62-v2-wip: the same tree plus this file, wip history (round 2).
- Round 3 (fix3): ppe-nss-issue62-v2 rebased onto julius/ppe-nss d341b5f19e0 with F1-F4 folded in
  (9920d8e4ea5, 27a5a628d4a); wip history ppe-nss-issue62-v2-wip-fix3; backup of the pre-fix3
  branch ppe-nss-issue62-v2-pre-fix3-20261128.

## Round 2: what the hardware does (public sources, read 2026-11-28)

Queue selection on HPPE, as far as public code shows it:
- UCAST_QUEUE_MAP_TBL (QM 0x810000, 3072 entries, word = profile_id[3:0] | queue_id[11:4]):
  index = src_profile*256 + dest_port (0-1023), 1024 + src_profile*256 + cpu_code, 2048 +
  src_profile*256 + service_code (qca-ssdk adpt_hppe_qm.c:983-1016, same in mainline
  ppe_config.c:982-1004). src_profile is the ingress port's MRU_MTU_CTRL_TBL bits 34-35
  (hppe_portctrl_reg.h:611-614). Which of the three ranges the QM uses for a frame is not in any
  public source; mainline's comment says "decided by the service code if enabled"
  (ppe_config.h:94-96).
- queue = map queue_id + UCAST_PRIORITY_MAP[profile*16 + int_pri].class (4 bits) +
  UCAST_HASH_MAP[profile*256 + hash].hash (8 bits) (hppe_qm_reg.h:799-836; mainline
  ppe_config.c:1018-1060). int_pri comes from the classifier with the highest PORT_QOS_CTRL
  precedence; ours puts the flow table first (flow 4, preheader 3, ACL 2, DSCP 1, PCP 0;
  read 0x00014608 on all ports). A flow entry picks int_pri through pri_profile (bits 63-67) ->
  FLOW_QOS_GROUP (L2 0xd00) -> int_pri: the per-flow knob that is known to move queues (round 1
  arm 2: up v4 on q0,4,7 = classes 0 and 4).
- Flow entry service code, bits 68-75 (hppe_flow_reg.h in_flow_tbl_0 :1017-1049). On HPPE
  Qualcomm's own use of a flow service code for queueing: nss-drv's nss_ppe_sc_type has SC 2
  ADV_QOS_BRIDGED and 6 ADV_QOS_ROUTED, "Advance QoS redirection" (ref-nss-drv/exports/
  nss_ppe.h:44-58), and qca-ssdk HPPE init maps SC 2 and 6 to queue 8 (ssdk_hppe.c:957-983);
  which tables the NSS firmware programs for them is not public.
- On APPE (nss-ppe, the only public flow -> service code -> host queue mechanism): flows carry
  PPE_DRV_SC_EDIT/NOEDIT_REDIR_COREn (ppe_drv_flow.c v4 service_code_get), each such code gets
  ppe_drv_sc_config(sc, sc, PPE_DRV_PORT_CPU): IN_L2_SERVICE_TBL dest_port_valid = TRUE,
  dest_port_id = CPU, direction DST (ppe_drv_sc.c:115-126, cases :224-262), plus the SC queue
  map (ppe_drv.c:383-418). Round 1 wrote only the queue map. APPE also has a per-port
  enq_service_code (adpt_appe_qm.c:66-80, L2_VP_PORT_TBL), absent on HPPE.
- IN_L2_SERVICE_TBL on HPPE/CPPE: IPE_L2 0x060000 + 0x4000 + sc*0x10 (non-APPE address,
  hppe_servcode_reg.h:58-108, hppe_servcode.c:138-146), bits dst_port_id_valid[0],
  dst_port_id[4:1], direction[5] (0 = destination), bypass_bitmap[29:6], rx/tx_cnt_en[30],[31].
  SC 17 -> 0x3a064110. SERVICE_TBL (IPE bypass bits incl. FLOW_SERVICE_CODE_BYP=14):
  0x00f000 + 0x6000 + sc*0x10 -> 0x3a015000 + sc*0x10. EG_SERVICE_TBL: 0x020000 + 0xc000 +
  sc*8, 2 words -> SC 17 0x3a02c088.
- EDMA rx preheader on HPPE carries the frame's service code in rx_pre4[7:0]
  (ref-qsdk-nss-dp edma_v1/edma_data_plane.h:46).

## Device read 2026-11-28 15:53 (READ-ONLY; router on another session's image r0+38661-a8525702f59, not an issue62 image)

  MRU_MTU_CTRL word1 (0x3a063004 + p*8), ports 0-7: 0x00000003 each -> src_profile 0 everywhere
    (rules out "the WAN port's src_profile picks an unwritten SC row" for this driver family;
    the driver never writes src_profile)
  SERVICE_TBL[0..7,17] 0x3a015000..: all 0;  IN_L2_SERVICE_TBL[0..7,17] 0x3a064000..: all 0
  EG_SERVICE_TBL[0],[17] 0x3a02c000/4, 0x3a02c088/c: all 0
  UCAST_QUEUE_MAP SC rows: SC3 profile0/1 = 0x808 (queue 128, profile 8), others 0;
    dest-port rows prof 0/1: port0 0x000, port p 0x(8+p)(p) -> queue 128+16p, profile p; prof 2/3: 0
  PORT_QOS_CTRL 0x3a060900+p*0x10: 0x00014608 all ports
  QID2RID w0-3 0x3ab5a000..c: 0xCDEFCDEF x4

## Mechanism (round 2)

Round 1 measured: SC 17 in the entries, SC-17 map entry = queue 16, frames still queued by the
destination port (CPU, queue base 0). Of the candidates, the device read rules out src_profile;
what is left: (H1) the QM uses the service-code row only for a frame whose destination the
service code set, i.e. its IN_L2_SERVICE_TBL entry has dst_port_id_valid - the one public
working example (nss-ppe) always sets it, round 1 left it 0; (H2) the flow entry's service code
never reaches the frame on this path; (H3) the QM never uses the service-code row for a frame
whose code came from the flow table. The fix (v2) implements H1. Arm K below decides it on the
round-1 image in minutes, before any new build.

If H1 is false, the per-flow knob left that is known to work is int_pri (pri_profile ->
FLOW_QOS_GROUP -> int_pri -> class): reserve int_pri 12-15 for host flows, class 12 on profile 0,
QID2RID word 1 nibbles 12-15 on host rings while NSS runs. Cost: host flows get one band of four
queues instead of three bands, and cpu_port_rate cannot shape a subset of them unless 12-15 hang
off L1 node 1 (then it shapes all of them): a feature trade (rule 1), so it is the fallback only.
Not implemented.

## Fix v2 (ppe-nss-issue62-v2, top commit)

- ppe_qm_init(): IN_L2_SERVICE_TBL[PPE_SC_HOST_FLOW] = DST_VALID | dst port QCA_PPE_CPU_PORT,
  direction 0, no bypass (qca_ppe_scheduler.c:591-593; defines qca_ppe.h:547-553). The entries
  already route to the CPU port, so this changes only the queue (if H1 holds). Host CPU per frame:
  unchanged from main's CPU-port flow path (one EDMA rx descriptor, ppe_flow_xmit()), 4 rings by
  rss_indir as for 0-11.
- Queue limit, re-decided: the third band is now 8 queues (8-11 and 24-27) on one L1 node. Static
  limit/4 each (round 1) lets the two hold twice the depth; limit/8 each halves what one flow's
  queue may hold, and the driver's own note on user ports (qca_ppe_scheduler.c, comment above
  ppe_ac_grp_get(): a quarter of 50 ms at 50 Mbit/s carries 26-31 Mbit/s of one flow, shared by
  four 43-44) says a static split costs a single flow throughput. Replacement: the eight share one
  kind-PORT admission group of port 0 sized ppe_ac_bufs(limit, 4*qm_ceiling), dynamic share each,
  as shaped user ports already do; static limit/8 only when no group is free
  (qca_ppe_scheduler.c:2003-2022). Total held <= limit, one busy queue may take most of it.
  Side effect: with cpu_port_rate set, port 0 takes one of AC groups 1-3.
- Commit message: its claim "frames were still counted on queues 0-3" is round 1's measurement;
  that the L2 entry moves them is NOT yet measured. Before the commit goes anywhere public, arm K
  (or arm 3) must show it, and the message gets the measured result added.

## Commands and results (round 2)

- tools/prior.py service code queue ucast map 62: nothing relevant (no rejected approach, no
  maintainer note, no prior series).
- KBUILD_TREE=/home/juliu/nss-edma/wt-hwfp tools/kcheck.sh /home/juliu/nss-edma/wt-issue62
  -> exit 0, no output (W=1), on ppe-nss-issue62-v2.
- Final branch ppe-nss-issue62-v2: adf949f8075 (top), e60914f0a53. Tree = wip tip minus this file
  (git diff --stat ppe-nss-issue62-v2 ppe-nss-issue62-v2-wip: PROGRESS.md only).
- kcheck (as above) on adf949f8075 -> exit 0, no output.
- git format-patch -1 --stdout <c> | wt-hwfp/.../linux-6.18.64/scripts/checkpatch.pl --strict --no-tree -
  adf949f8075: 0 errors, 0 warnings, 0 checks (204 lines); e60914f0a53: 0/0/0 (148 lines).


## Round 3 (G3, 2026-11-28): kreview-issue62.md F1-F4 fixed, fix3 image

### Rebase
- julius/ppe-nss had moved (0514ded08c1 -> d341b5f19e0, rebased onto newer openwrt/main, includes
  89688e370dd "qca_edma: segment a GSO frame of short segments in software"). Backup branch
  ppe-nss-issue62-v2-pre-fix3-20261128 = adf949f8075 (old). `git rebase --onto julius/ppe-nss
  0514ded08c1 ppe-nss-issue62-v2`: clean, range-diff "=" for both commits (53d5b817825, 0140b7c2bad).

### Mechanisms and why each change covers every caller
- F1 (owner: qca_edma commit). `priv->fw_ring` was cleared only by qca_edma_cpu_queues_to_host(),
  whose only caller is nss_core_fault() (nss_core.c:938). nss_core_halt() (nss_core.c:449-494,
  `echo 0 > boot`, nss_remove/unbind) ends in schedule_work(edma_reset) -> nss_edma_settle()
  (:360, only with !core->loaded) -> edma_reset(shared) -> edma_reconfigure() -> edma_hw_init() ->
  edma_qid2rid_set() with fw_ring still 0: queues 0-15 -> ring 0, which the host never enables, and
  only words 0-3 written. Fix: edma_hw_init() calls edma_qid2rid_fw_set(priv, -1) instead
  (qca_edma.c:1533-1536). edma_hw_init() begins with edma_hw_reset() (the block reset line), which
  takes any firmware ring down, so "no firmware ring" is the true state after it for every caller:
  probe (fw_ring already -1), edma_reconfigure() from MTU / ethtool -L / -G / --reset (all refuse
  while edma_shared() except the shared reset, qca_edma.c:1574-1586, :1632, :1654, :1900, :2580),
  and the restore inside edma_reconfigure(). A root `ethtool --reset <conduit> dma-shared` while
  the firmware runs also resets the block under it; pointing queues at its ring after that would be
  wrong too. ethtool -X (edma_set_rxfh -> edma_qid2rid_set) keeps fw_ring as before.
- F4 (owner: qca_edma commit). With fw_ring >= 0, word 3 (queues 24-31) was written whole, so 28-31
  were moved to host rings (qid % num_queues) though the comment said they keep the firmware's
  value. Fix: skip qids >= QCA_EDMA_FLOW_QUEUE + QCA_EDMA_FLOW_QUEUES while fw_ring >= 0, build a
  nibble mask, regmap_write() a full word and regmap_update_bits() a partial one
  (qca_edma.c:1469-1496). Under qid2rid_lock; the regmap is MMIO, no cache, locking disabled
  (qca_edma.c:2572-2577 per the kreview), so the read-modify-write is atomic against every other
  table writer (all go through __edma_qid2rid_set()). Comment and commit message now say "every
  queue above the flow queues".
- F2 (owner: qca_ppe commit). Text only: commit message paragraph 3 and the CPU-port comment in
  __ppe_port_queue_limit_set() now say the group is one of the three a shaped user port can take
  (ppe_ac_grp_get() hands out groups 1..PPE_AC_GROUPS-1, qca_ppe_scheduler.c:1907-1945), and that a
  user port shaped while all are taken splits its depth statically (:2073-2076, unchanged).
- F3 (owner: qca_ppe commit). Text only: PPE_SC_HOST_FLOW comment (qca_ppe.h) cites public nss-ppe
  (ref-clo/nss-ppe drv/exports/ppe_drv_sc.h: PPE_DRV_SC_EDIT_REDIR_CORE0 = 17; ppe_drv_sc.c
  ppe_drv_sc_config(EDIT_REDIR_CORE0, .., PPE_DRV_PORT_CPU)); `grep SERVICE_CODE\|PPE_SC_` over the
  driver: only ppe_flow_encode() and ppe_qm_init() use 17.

### Commands and results
- wip commits on ppe-nss-issue62-v2-wip-fix3 (14ce2fb8f25): 65863816574 (F1+F4), 14ce2fb8f25 (F2+F3).
- Squashed by cherry-pick + amend onto julius/ppe-nss: ppe-nss-issue62-v2 = 9920d8e4ea5 (qca_edma),
  27a5a628d4a (qca_ppe). `git diff HEAD 14ce2fb8f25` empty.
- KBUILD_TREE=/home/juliu/nss-edma/wt-hwfp tools/kcheck.sh wt-issue62 (W=1): rc 0, no output, on
  9920d8e4ea5 and on 27a5a628d4a.
- checkpatch --strict --no-tree (wt-hwfp linux-6.18 scripts): 9920d8e4ea5 0/0/0 (172 lines),
  27a5a628d4a 0/0/0 (206 lines). kernel-doc -v -none qca_edma.c: no warnings.
- wt-hwfp: detached 9920d8e4ea5..27a5a628d4a + a2799c5d458 (pick of 1050a747e8a hang-detect) +
  92ae745e5db (pick of c9b1d769f90 mock). make defconfig: diff vs previous .config only upstream
  package churn (brcmsmac dropped, rtw89 USB/variants added); pins present (KERNEL_DEVMEM, BusyBox
  devmem, NSS fw 12.5, kmod-ramoops, ATH11K_NSS_WIFI, openssh-server; no NSS_MEM_PROFILE symbol in
  this ppe-nss config, same as fix2).
- Build: bash scratchpad/issue62/build.sh /home/juliu/nss-edma/wt-hwfp fix3 (log
  scratchpad/issue62/build-fix3.log) -> rc=0, 1071 s (make target/linux/clean, make -j16; another
  session's make ran in prs/work/qca-8021q-build-owrt meanwhile). Image revision
  r0+38670-92ae745e5db, 22026512 bytes. Build dir sources carry the fixes (grep of
  edma_qid2rid_fw_set(priv, -1) in qca_edma.c and the new PPE_SC_HOST_FLOW comment in qca_ppe.h: 1
  each; qca_edma.o rebuilt 19:32 local).
- Copied: /home/juliu/nss-edma/scratchpad/issue62/fix3.bin, fix3.config.buildinfo, fix3.bin.sha256
  (sha256 56d40283ae16d279aded6e3bdfda44a81e8601c1810a27f7ee721f4a24e6c619).
- wt-hwfp left detached at 92ae745e5db (fix3 tree), as after fix2.

### Bench steps for fix3 (main session; bench.lock; dead-man armed for every step that can cut LAN)
Image: /home/juliu/nss-edma/scratchpad/issue62/fix3.bin (sha256 in fix3.bin.sha256). Restore target:
the current daily (check scratchpad/daily-current.bin revision first). Load, client and q helper as
in "Bench procedure" above. Log per-core busy and softirq % beside every throughput.

Readback after boot and after NSS boot:
  devmem 0x3a064110 32   # IN_L2_SERVICE_TBL[17] = 0x00000001
  devmem 0x3a818110 32; devmem 0x3a819110 32   # SC-17 queue map = 0x00000100
  for i in 0 1 2 3; do devmem $((0x3ab5a000 + i*4)) 32; done   # QID2RID w0-3
  NSS on: 0x00000000 0x00000000 then w2 = host rings for 16-23, w3 low 16 bits = host rings for
  24-27 and high 16 bits (queues 28-31) = what the firmware wrote (F4: compare with a NSS-on read of
  fix2, which showed 0xCDEFCDEF, i.e. host rings; on fix3 the high half is the firmware's value).
  Record that value: no queue map of this driver reaches 28-31 (highest CPU queue 27), so it is the
  state base had for 16-31 while the firmware ran; a ring id of 3 there would matter only if a map
  ever pointed at 28-31.

- Arm 3 (uci nss-wifi.general.offload=1, NSS on): mock down/up IPv4, down IPv6, 3 runs x 30 s,
  4 streams: frames on q16-27 (q helper), not 0-11; edma_rxdesc IRQs rise on all four rings;
  conntrack [HW_OFFLOAD]; dmesg clean. Pass = rates as fix2 (320/160/316 Mbit/s).
- Arm 4 (offload=0, NSS off): same runs; QID2RID all four words host rings; rates as base.
- F1 check (NSS on, dead-man armed first because base/fix2 lose LAN receive here):
  1. echo 0 > /sys/kernel/debug/nss*/boot   (core halted, shared EDMA reset runs from a work item)
  2. sleep 3; LAN receive works: ping the router from the PC/Pi over lan; ssh stays up.
  3. QID2RID words 0-1 read 0xCDEFCDEF (host rings), words 2-3 too.
  4. echo 1 > /sys/kernel/debug/nss*/boot; after the boot QID2RID reads 0x0 0x0 <host> <host, high
     half the firmware's>; arm 3 one run passes again; dmesg clean. Disarm the dead-man.
- Arm 7 (cpu_port_rate, only if a host flow at priority >= 8 can be made): devlink dev param set
  <dev> name cpu_port_rate value <kbit> cmode runtime; a flow to an xdev whose priority profile
  maps to int_pri >= 8 (e.g. DSCP/skb priority rule that sets a pri_profile of 8+ on the offloaded
  entry; if no such knob is reachable without code, skip and say so). Readback q8-11 and q24-27
  AC_UNI: same nonzero group in bits 5:4, bit 17 set; group limit bits 14:4; depth under load at
  0x3a84e000 + q*16. Decision as in round 2's arm 7.
- Restore the daily; check bootid, dmesg count 0, SQM running.

### Open
- Leftover 4 (fix2 first-run 60 s hang): capture SYNs on pppoe-wan if it recurs.
- Leftover 5 (xmit_stale 15799): recorded in notes qca-ppe-flow.md Suspected defects; read
  xmit_stale right after boot and after each fw4 reload on the next offload=0 boot.

### Next step
Main session benches fix3.bin in the next slot after 02:30 (arm 3, arm 4, F1 check, arm 7 if
possible). After a pass: add the measured line to the qca_ppe commit message, fold into ppe-nss.

## Bench procedure (main session; bench.lock; self-restoring; ends on the daily)

Images: K uses the existing round-1 FIX image /home/juliu/nss-edma/scratchpad/issue62/fix.bin
(entries carry SC 17; sha 3ba6af8e...). FIX2 = ppe-nss-issue62-v2 + TEST-ONLY mock c0a24f38e53,
built in wt-hwfp from the ppe-nss config like fix.bin (scratchpad/issue62/build.sh). BASE stays
/home/juliu/nss-edma/scratchpad/issue62/base.bin. Restore target: scratchpad/daily-current.bin
(check its revision first). Load as round 1: tools/bench/etype-mock.sh up, fw4
flow_offloading=1 flow_offloading_hw=1, client = Pi netns sw behind mock port sw1, netperf/iperf3
-R to OPC (tools/opc-flent.sh up), 4 streams.

Helper on the router (paste once per boot):
  q() { i=0; while [ $i -lt 32 ]; do printf '%d ' $(devmem $((0x3a024000 + i*16)) 32); i=$((i+1)); done; echo; }
  # q: queue tx packets q0..q31 (round-1 readback address)

### Arm K: which knob moves an SC-17 frame to queue 16 (fix.bin, minutes, no build)
1. Flash fix.bin; uci set nss-wifi.general.offload=0; commit; reboot (no NSS: frames on host
   rings whatever the queue, so nothing is lost while testing). Mock up, load running.
2. Baseline: devmem 0x3a064110 32 (expect 0x00000000); devmem 0x3a818110 32 (0x00000100);
   devmem 0x3a015110 32 (0); q; sleep 10; q -> expect q0-11 rising, q16-27 flat (round 1).
3. K1 (H1): devmem 0x3a064110 32 0x00000001; sleep 2; q; sleep 10; q.
   PASS = q16-27 rise and q0-11 stop rising except control traffic; throughput unchanged.
   Then devmem 0x3a064110 32 0; sleep 2; q; sleep 10; q -> back on q0-11. Repeat K1/off twice
   more (3 runs). Record /proc/interrupts edma_rxdesc* deltas (all four rings) and per-core
   busy/softirq % beside Mbit/s.
4. Only if K1 fails, K2 (is the code applied at the L2 stage at all?): pick a PPE port P with no
   carrier (ip -br link: NO-CARRIER; its queues are 128+16P .. 128+16P+15 in QTX at
   0x3a024000 + q*16). devmem 0x3a064110 32 $((1 | P<<1)); sleep 5; read those queues and q;
   devmem 0x3a064110 32 0 at once. Frames leaving the CPU queues for P's queues = code applied,
   QM ignores the row (H3); no change = code never applied (H2). Either way: fallback design
   (int_pri classes), report back before writing it.
5. With K1 PASS: uci set nss-wifi.general.offload=1; reboot (NSS up, queues 0-15 -> ring 0);
   devmem 0x3a064110 32 0x00000001 after boot; mock load: replies must flow (round-1 arm 3 got
   0 Mbit/s); QID2RID w0-3 = 0,0,host,host. Then devmem 0x3a064110 32 (does the NSS firmware's
   boot leave it alone? it was written after boot here; FIX2 answers that).
6. Restore: devmem 0x3a064110 32 0 (harmless either way, the image is replaced next), uci set
   nss-wifi.general.offload back to what the image had, flash the daily.

### FIX2 arms (round-1 arms 3-7 on the new image)
- Readback after boot and after NSS boot: devmem 0x3a064110 32 = 0x00000001; 0x3a818110 and
  0x3a819110 = 0x00000100; QID2RID as above.
- Arm 3 (offload=1) and 4 (offload=0): mock down/up v4, down v6, 3 runs x 30 s: frames on q16-27,
  not 0-11 (q helper); rxdesc IRQs rise on all four rings; per-core busy/softirq beside Mbit/s;
  conntrack [HW_OFFLOAD]; dmesg clean.
- Arm 5: SQM ppe_cake configured before boot (not restarted at runtime: round 1's runtime
  restart left the flows in software), offload=1, wired Pi, flent tcp_ndown/tcp_nup: shaped rate
  reached, flows [HW_OFFLOAD], cycles/packet vs the daily (shape-prof.py).
- Arm 6: Wi-Fi steered regression, 60 Mbit/s UDP switch port -> station 12 s, host bridge packets
  under ~900 (e2bb929af69's measurement).
- Arm 7 (queue limit): devlink dev param set <dev> name cpu_port_rate value <kbit> cmode runtime,
  a flow at priority >= 8 to an xdev (and one to a plain CPU-port path for the CPU's own band).
  Readback: devmem 0x3a848080 32 .. 0x3a8480b0 (q8-11) and 0x3a848180 .. 0x3a8481b0 (q24-27):
  PPE_AC_GRP_ID bits 5:4 the same nonzero group, bit 17 (dynamic) set; group limit
  devmem $((0x3a84c004 + g*16)) 32 bits 14:4 = bufs; depth under load from
  0x3a84e000 + q*16 (PPE_QM_AC_UNI_CNT). Decision: one flow at the shaped rate within 5 % of
  the rate, total held (sum of the 8 depths) <= the group limit. If one flow loses throughput
  against the round-1 static limit/4 image (fix.bin), keep the group and report the numbers;
  the static /8 fallback is only for no free group.
- Restore the daily; check bootid, dmesg count 0, SQM running.

### Round 4 arms (fix4.bin: ppe-nss-issue62-v3 + hang-detect + mock; P1 and P2)
Image /home/juliu/nss-edma/scratchpad/issue62/fix4.bin (sha256 in fix4.bin.sha256, DISTRIB_REVISION in
fix4.revision). Run the fix3 arms above on it first (readback, arm 3, arm 4, F1 check); fix4 has the
same datapath plus the two arms below. Dead-man armed for both: they stop and restart the NSS core.
Registers (EDMA at 0x3ab00000; firmware rings on ipq807x are rx 0-11, fill 0-3, tx 0-19, the host's
rx 12-15, fill 4-7, tx 20-23):
  RXDESC_CTRL(n) 0x3ab39018 + n*0x1000, RXFILL_RING_EN(n) 0x3ab2901c + n*0x1000,
  TXDESC_CTRL(n) 0x3ab01010 + n*0x1000; QID2RID w0-3 0x3ab5a000-c.
- Arm P1 (a rebuild during a boot is refused): NSS on and settled.
  1. echo 0 > /sys/kernel/debug/*.nss/boot; then, in one shell, start the boot in the background
     (echo 1 > .../boot &) and loop for 3 s: ip link set eth0 mtu 1600; ethtool -G eth0 rx 1024;
     ethtool -L eth0 combined 2; ethtool --reset eth0 dma (any that would rebuild the rings).
  2. Pass: every attempt during the boot returns EBUSY (ip: "the NSS firmware shares the rings" in
     dmesg / extack), none is accepted; the boot completes; arm 3 one run passes; dmesg has no EDMA
     reset or descriptor error.
  3. After echo 0 > .../boot (core in reset, claim dropped) the same commands succeed. Restore
     mtu 1500 (or the original), ring size and channel count, then echo 1 > .../boot.
- Arm P2 (the halt stops the firmware's rings at once): NSS on, LAN ping from the PC running.
  1. echo 0 > /sys/kernel/debug/*.nss/boot; immediately (same command line, before the reset work
     can run) read RXDESC_CTRL 0, RXFILL_RING_EN 0, TXDESC_CTRL 0 (and a few more of rx 0-11,
     fill 0-3, tx 0-19): all read 0 with no delay; QID2RID w0-1 read the host rings (0xCDEFCDEF),
     w2-3 host rings.
  2. Pass: the PC's LAN ping to the router keeps answering at once (no gap waiting for the work
     item); ssh stays up; host rings rx 12-15 / fill 4-7 / tx 20-23 still read enabled.
  3. echo 1 > .../boot: the boot works (settle ran), QID2RID back to 0x0 0x0 <host> <host, high half
     the firmware's>; arm 3 one run passes; dmesg clean. Disarm the dead-man.
- Restore the daily as above.

## Open questions (bench answers them)
- H1 vs H2/H3 (arm K).
- Does the NSS firmware rewrite IN_L2_SERVICE_TBL[17] at boot (FIX2 readback after NSS boot)?
  If it does, qca_ppe_fw_booted() has to write it back like the pri map (not added: no evidence).

## Next step
Main session: arm K on fix.bin. PASS -> build FIX2 and run its arms, then add the measured line
to the commit message and fold into ppe-nss. FAIL -> K2, then the fallback design.

## Round 4 (G4): older defects P1 and P2 from kreview-issue62-r2.md, branch ppe-nss-issue62-v3

Base: ppe-nss-issue62-v2 27a5a628d4a (v2 stays as it is). Fixes: tags use the SHAs on this
branch's history: 58d1e8c9074 (nss-wifi-drv) and e41bcafd550 (qca_edma "let the host take the
CPU-port queues back"); the brief's 802de38091f / 5ac2e8ef7f0 are not ancestors of HEAD
(git merge-base --is-ancestor), they are the same commits on another branch.

### P2 mechanism
nss_core_halt() (nss_core.c:449) puts the core in reset and frees the lent pbuf pages
(nss_pbuf_pool_free :496, kfree) and the coherent blocks (nss_mem_free_all :497) while the
firmware's EDMA rings (rxdesc/rxfill/txdesc below the host's, enabled only by the firmware;
edma_shared() reads them, qca_edma.c:1588) are still enabled and QID2RID 0-15 still name ring 0
(fw_ring 0). Only the work item (schedule_work :494 -> nss_edma_settle :360 -> edma_reset ->
edma_reconfigure -> edma_hw_init's block reset :1526) stops them, later, and not at all when
edma_page_pools_create() fails (:2525). Fix: qca_edma_fw_release() (new export): QID2RID back to
the host (edma_qid2rid_fw_set(-1)) and plain 0 writes to every RXDESC_CTRL / RXFILL_RING_EN /
TXDESC_CTRL below the host's rings; nss_core_halt calls it right after the reset is asserted,
before any free. Every stop path (boot timeout :880, nss_core_stop :924, restart fault :979,
debugfs boot 0 :1019, nss_remove/unbind :1483) goes through this one halt body. Public
precedent for "clear enable, then free": nss-dp edma_v1 edma_cleanup() (edma_data_plane.c:335-425).

### P1 mechanism
edma_shared() (qca_edma.c:1588 on v2) reads only the firmware rings' RX_EN. nss_core_boot()
holds core->lock, not rtnl, releases the core (nss_core.c:878 after the P2 commit) and waits up
to 2 s (:880); the firmware enables its ring some way into that. An MTU change, ethtool -G/-L or
a non-shared DMA reset under rtnl in that window passes edma_shared() and resets the block under
the booting core (nss_edma_settle() comment :355-358 forbids that). nss_core_restart() reaches
it after any fault. Fix: qca_edma fw_lock mutex held from edma_shared() through the rebuild in
all four callers, fw_claimed honoured by edma_shared(); qca_edma_fw_claim() at the start of
nss_core_boot() (waits for a rebuild under way; none starts after), released by
qca_edma_fw_release() in the halt and on a boot error before the core runs. Refuse, not wait:
the callers are user requests that already return -EBUSY while the firmware shares the block;
waiting would hold rtnl for the whole boot. Not cleared on fault (deviation from the brief's
"cleared on halt/fault"): at nss_core_fault() the core is not in reset yet, so a reset is still
forbidden; the halt that follows (restart work, or the WLAN driver's nss_core_stop()) drops it.
Lock order: rtnl -> core->lock -> fw_lock (settle -> edma_reset); claim/release under core->lock
take only fw_lock; nothing under fw_lock takes rtnl or core->lock (edma_ndo_open/stop are direct
calls: napi, irq masks).

### Commits (ppe-nss-issue62-v3, on 27a5a628d4a)
- 8739e2a0190 qualcommax: qca_edma: stop the NSS firmware's rings when its core halts
- 2c5bbf91de6 nss-wifi-drv: stop the firmware's EDMA rings before freeing its memory (Fixes 58d1e8c9074)
- a8bbcfddd6e qualcommax: qca_edma: refuse a rebuild while an NSS core boots (Fixes e41bcafd5509)
- a893989a4f4 nss-wifi-drv: claim the EDMA block before releasing a core (Fixes 58d1e8c9074)
Renamed by the Fixes-tag rewrite (G5, trees byte-identical, backup ppe-nss-issue62-v3-pre-tag-20261128):
d55d359d470 (was 9920d8e4ea5, Fixes e41bcafd5509), 9f939fe42a6 (was 27a5a628d4a, Fixes 4620a8593121),
f92c8307b78, c90e13733dc, 38221959ff8, 8dcd0638c5c (the four above). kreview r3: no findings
(patches/wip/dsa-8021q-ppe-20261128/kreview-issue62-r3.md).
wip history: ppe-nss-issue62-v3-wip (4582924d91d; tree equal to the final one except the
kernel-doc reflow of qca_edma_fw_release()).

### Checks
- KBUILD_TREE=wt-hwfp tools/kcheck.sh wt-issue62 and scratchpad nsscheck.sh (W=1 build of
  nss-wifi-drv src with the tree's qualcommax include/linux first): rc 0, no output, on the final
  tree before the reflow (18:59). wt-hwfp's kernel build dir then disappeared mid-run (another
  session's target/linux/clean), so the per-commit runs and the final run used
  KBUILD_TREE=wt-ipmr-v5 (linux-6.18.64, prepared 2026-11-22): every commit kcheck 0 / nsscheck 0,
  no output. nsscheck catches errors (an injected wrong-arity call failed as expected).
- checkpatch.pl --strict --no-tree on each commit: 0/0/0. kernel-doc -none qca_edma.c: clean.

### fix4 image (G5, 2026-11-28 20:21 local)
wt-hwfp (was detached 0be7ba9a5fa, nsfix2 = vp-nsfix d5caca2cbeb + hang-detect; saved in
scratchpad/issue62/fix4-hwfp-prev-head.txt and fix4-hwfp-prev.config) -> detached 8dcd0638c5c +
1050a747e8a (hang-detect, as aa5fc7e91f4) + c9b1d769f90 (mock, as b73e0d50a02). Config: fix3.config.buildinfo
+ .claude/build-local.config, make defconfig; diffconfig equal to fix3's; pins NSS_FIRMWARE_VERSION_12_5,
ATH11K_NSS_WIFI, kmod-ramoops, BusyBox devmem, KERNEL_DEVMEM, openssh-server present (no NSS_MEM_PROFILE
symbol exists on ppe-nss). bash scratchpad/issue62/build.sh wt-hwfp fix4: rc 0, 344 s.
scratchpad/issue62/fix4.bin sha256 5e8b1cf30e89c971827f00a7bd827422412851e1dfb6e4849b27d7ff0f12aabd,
DISTRIB_REVISION r0+38674-b73e0d50a02 (unpacked squashfs), config.buildinfo = fix3's. System.map and
nss-wifi-drv.ko carry qca_edma_fw_claim/qca_edma_fw_release. Bench arms: "Round 4 arms" in the bench section.

### Bench steps (main session; not run here; build from this branch + mock as fix3)
1. Image boots, NSS on: dmesg clean; QID2RID as fix3 round 3.
2. P1: while NSS boots (echo 0 then echo 1 > /sys/kernel/debug/nss*/boot, in parallel loop
   `ip link set eth0 mtu 1600` / `ethtool -G eth0 rx 1024`): every rebuild during boot returns
   EBUSY ("the NSS firmware shares the rings"), boot completes, arm 3 passes; after echo 0 the
   same commands succeed (core in reset). Restore mtu/rings.
3. P2 (dead-man armed): echo 0 > boot; immediately read 0x3ab39018 (RXDESC_CTRL 0) and
   0x3ab2901c (RXFILL_RING_EN 0), 0x3ab01010 (TXDESC_CTRL 0): 0; QID2RID w0-1 host rings; LAN ping
   from the PC works at once (not only after the work item). echo 1: boot works (settle ran).
4. Restore the daily.


## Round 5 (2026-11-29): boot=0 times out with a started wifili (diag-fix4-halt.md), fix5 image

### Mechanism (from diag-fix4-halt.md, re-read in the code this run)
nss_boot_set(0) (nss_core.c) clears up, nss_wifili_reset(core, true) queues ath11k's reset, then waits
NSS_HALT_TIMEOUT for loaded to drop. ath11k's reset reaches nss_wifi_soc_unregister() (from
ath11k_dp_free, mac80211 patch 900), which since 2bf34e23c74 branched on soc->started && core->running.
running is still true (only nss_core_halt() and nss_core_fault() clear it), so it took the "tell it to let
go" branch (nss_wifili_soc_stop) and never halted: loaded stays true, -ETIMEDOUT after 30 s, and up is
left 0 on a running core, so nss_wifi_pdev_register() -> nss_core_resume() returns early and Wi-Fi stays
stopped (vdev register -EAGAIN, mac80211 reconfig WARNs).

### Changes (ppe-nss-issue62-v4)
1. nss_wifi_soc_unregister() (nss_wifili.c): a started instance on a running core is told to let go
   (nss_wifili_soc_stop, as before); on a dead core it is marked stopped (as before). Then the core is
   halted (nss_core_stop + nss_wifili_forget) when it is dead OR a stop was asked for (!up), once no
   instance is still started. Deviation from the diag's sketch (which took the dead-core branch for
   !up, without the stop messages): with two started instances (QCN9074 boards) the first unregister
   would mark its instance stopped while the firmware keeps reaping that instance's rings, which ath11k
   frees next - the exact hazard the comment names. Sending the stop first and halting at the last
   unregister covers one and several instances. Cost: the stop messages before the halt (slot 4 showed
   them completing: "wifili 203: stopped, reset rc 0").
2. nss_boot_set() (nss_core.c): on -ETIMEDOUT, WRITE_ONCE(core->up, true) - the halt did not happen,
   the core still runs, so resume must work. Owner: 58d1e8c9074 (the add commit, where the timeout
   and this state were introduced), not 2bf34e23c74.

Callers / locking: nss_wifi_soc_unregister() holds nss_wifili_lock, then core->lock in
nss_wifili_soc_stop and again in nss_core_stop -> nss_core_halt (core->lock, then qca_edma fw_lock in
qca_edma_fw_release). Both sequences already existed in this function (running and dead branches);
nss_wifili_start_locked() takes the same order (nss_wifili_lock -> core->lock). No new lock pair.
nss_core_halt() takes no rtnl (rtnl users: nss_edma_settle from the edma_reset work, nss_phys_arm_ports,
nss_mc_work/drain, redir bind/print - none called from the halt; nss_mc_flush takes nss_mc_lock only).
nss_boot_set() waits with no lock held. nss_remove() sets nss_wifili_core NULL first (nss_wifili_bind),
so a later unregister returns before this code. Crash path: nss_core_fault() clears running and
schedules restart; restart's nss_wifili_reset(core, true) -> unregister sees !running -> halts at the
last instance, unchanged. A fault during soc_stop leaves running false, so the core is halted here as
a dead one; the restart's own halt is then a no-op (nss_core_halt returns on !loaded). After a
boot=0 halt here, nss_boot_set's own halt is a no-op and nss_wifili_halted() forgets again (idempotent).

### Practice for a fix of a published ppe-nss commit
julius/ppe-nss is rewritten on nearly every push (local reflog of refs/remotes/julius/ppe-nss: 26 of 29
updates are not fast-forward), nss-wifi-drv keeps 8 commits and none carries Fixes:; content changed
with the same subjects in 78403d9432a->06531c585de and 8d06a2906a0->243def11743 (squashed into owners).
So: squash + force-push (not done here).

### Commits and branches
- ppe-nss-issue62-v3 untouched (8dcd0638c5c).
- ppe-nss-issue62-v4-wip: v3 + 0449cc55bc9 (wip fix) + PROGRESS commits.
- ppe-nss-issue62-v4: v3 with fix 2 squashed into 58d1e8c9074 (now 469520ea8d6) and fix 1 into
  2bf34e23c74 (now e051e716c65; message: "A core that has died, or is being stopped, is halted only once
  every started instance has unregistered"); autosquash rebase from 58d1e8c9074~1, 48 commits, no
  conflict. The two Fixes: 58d1e8c9074d tags (stop the firmware's EDMA rings..., claim the EDMA block...)
  retargeted to 469520ea8d61. Top d9790bb6123.
  Checks: git diff ppe-nss-issue62-v4-wip ppe-nss-issue62-v4 empty; git diff v3 v4 == git diff v3 v4-wip
  (fix only, 2 files, +22 -13); every Fixes: in v4~48..v4 is an ancestor.
- ppe-nss-issue62-v4-bench (TEST-ONLY, never pushed): v4 + picks of 1050a747e8a (hang-detect) and
  c9b1d769f90 (mock); git diff b73e0d50a02 HEAD == git diff v3 v4 (fix4 tree + the fix only).

### Checks
- KBUILD_TREE=wt-stadown-v3 scratchpad nsscheck.sh wt-issue62 (W=1, nss-wifi-drv src): rc 0, no output.
- checkpatch --strict --no-tree on git diff v3 v4: 0/0/0, 52 lines.

### fix5 build setup (2026-11-29 01:32 local)
wt-issue62 had no build state. dl -> ~/nss-edma/openwrt/dl; feeds.conf = wt-hwfp's (nss feed ppe-nss);
feeds luci/nss/packages/routing/telephony/video copied from wt-hwfp (luci 9c746a7ba8, nss 1f60d7e,
packages 7eef26d, routing ea8633d, telephony 9bcb6d7, video 81bca9f; the trees fix4 was built from),
feeds update -i, install -a. .config = fix4.config.buildinfo + .claude/build-local.config, make defconfig
(log scratchpad/issue62/defconfig-fix5.log, same 3 Kconfig recursion warnings as fix4). diffconfig vs fix4's
buildinfo: + kmod-netconsole=y (fix4 lacked it), + sqm-scripts=y (selected by luci-app-sqm). Pins present:
NSS_FIRMWARE_VERSION_12_5, ATH11K_NSS_WIFI, kmod-ramoops, kmod-netconsole, BusyBox devmem, KERNEL_DEVMEM,
openssh-server. Worktree on ppe-nss-issue62-v4-bench.
Build (running): ~/.cargo/config.toml moved aside for make tools/install only (build.md), then
toolchain/install, make package/kernel/nss-wifi-drv/compile, then bash scratchpad/issue62/build.sh
wt-issue62 fix5. Log: scratchpad/issue62/build-fix5-prep.log and build-fix5.log.

### Round 5 bench (main session; bench.lock; dead-man armed for every step; ends on the daily)
Image /home/juliu/nss-edma/scratchpad/issue62/fix6.bin (sha256 and DISTRIB_REVISION in
scratchpad/issue62/fix6.sha256; it replaces fix5.bin, which lacks the kreview E fix). Same tree as fix4 + the two fixes only, plus kmod-netconsole. Restore
target: the daily (check scratchpad/daily-current.bin revision first). Log per-core busy and softirq %
beside every throughput. B=/sys/kernel/debug/39000000.nss/boot. Registers as in "Round 4 arms":
RXDESC_CTRL(n) 0x3ab39018 + n*0x1000, RXFILL_RING_EN(n) 0x3ab2901c + n*0x1000, TXDESC_CTRL(n)
0x3ab01010 + n*0x1000, QID2RID w0-3 0x3ab5a000-c.

Precondition (each cycle): ath11k loaded, uci nss-wifi.general.offload=1, both APs up (iw dev shows
the interfaces and SSIDs; slot 3 had none and is not a control), wifili started (dmesg "wifili: txdesc"
after the last "core 0 booted"), dmesg cut-here count and q6 "fatal error" count noted.

- H (3 halt/boot cycles, ~2 min each):
  1. time sh -c "echo 0 > $B"; echo rc=$?    (pass: rc 0 in about 15 s or less, not -ETIMEDOUT at 30 s)
  2. cat $B = 0; dmesg: "wifili <n>: stopped, reset rc 0" then the halt; RXDESC_CTRL(0..3) bit 0 clear;
     QID2RID w0-3 0xCDEFCDEF; LAN ping from the PC answers throughout.
  3. Count cut-here and q6 "fatal error" between the two writes, and q6 fatal errors within 10 s of the
     halt (the DOG_HB item of the diag: "starvation of task WLAN RT1" 2.7 s after a halt on fix4).
     Expected and by design: the APs stay down while the core is halted (vdev register -EAGAIN); record
     whether mac80211 WARNs (util.c ieee80211_reconfig, sta_info.c) - separate queued item, not a fail.
  4. echo 1 > $B; pass: "Wi-Fi data plane restarted", iw shows the SSIDs again, a client associates,
     QID2RID back to 0x0 0x0 <host> <host, high half the firmware's>.
  Pass: rc 0 3/3, core halted each time, Wi-Fi back 3/3. Controls held: fix4 ETIMEDOUT 3/3 with ath11k
  (slot 4: 141.03, 238.66, 279.24 s), ath11k unloaded halt in 0.5 s (slot4-p12-noath11k.log).
  If a halt still times out: Wi-Fi must come back without a boot write (fix 2: up restored, so the
  re-registered radios resume the core) - record the time to "Wi-Fi data plane restarted".
- P1 re-run with ath11k loaded (Round 4 arm P1): echo 0 > $B (now rc 0), then echo 1 > $B & and for 3 s
  ip link set eth0 mtu 1600 / ethtool -G eth0 rx 1024 / ethtool -L eth0 combined 2 / ethtool --reset eth0
  dma: every attempt during the boot EBUSY, boot completes, Wi-Fi restarts; after a later echo 0 the
  same commands succeed; restore mtu 1500, ring size, channels; echo 1.
- P2 re-run with ath11k loaded (Round 4 arm P2): PC ping running; echo 0 > $B; right after it returns,
  read RXDESC_CTRL 0-11, RXFILL_RING_EN 0-3, TXDESC_CTRL 0-19 = 0, host rings rx 12-15 / fill 4-7 /
  tx 20-23 still enabled, QID2RID w0-1 0xCDEFCDEF; ping without a gap; echo 1: boot and Wi-Fi back.
- #62 (one run): offload=1, NSS on and settled, tools/bench/etype-mock.sh up, fw4 flow_offloading=1
  flow_offloading_hw=1, Pi netns behind mock port sw1, one 30 s 4-stream download (netperf/iperf3 -R
  from OPC, tools/opc-flent.sh up): frames on q16-27 (q helper), not 0-11; edma_rxdesc IRQs on all four
  rings; conntrack [HW_OFFLOAD]; rate as fix3/fix2 (~320 Mbit/s); per-core busy/softirq beside it;
  dmesg clean.
- Restore the daily; check bootid, dmesg count 0, SQM running.

### fix5 build results
- make -j16 tools/install (cargo config aside, restored after; ~/.cargo/config.toml back): rc 0, 01:32-01:43.
  toolchain/install: rc 0, -01:51. A first package/kernel/nss-wifi-drv/compile before the kernel failed in
  gpio-button-hotplug (no kernel built yet); make target/linux/compile: rc 0 (01:52-02:07).
- make -j16 package/kernel/nss-wifi-drv/compile: rc 0 (02:16). Clean + compile V=s
  (scratchpad/issue62/pkg-fix5.log): rc 0, no "warning:" or "error:" lines; build_dir sources carry
  both changes (grep 1 each), nss-wifi-drv.ko 1364440 bytes.
- Image: bash scratchpad/issue62/build.sh wt-issue62 fix5 (make target/linux/clean, make -j16): rc=0, 850 s
  (02:17-02:31), log scratchpad/issue62/build-fix5.log. DISTRIB_REVISION r0+38674-6c583a0c37f (root's
  /etc/openwrt_release). scratchpad/issue62/fix5.bin, 24350992 bytes, sha256
  e822f25fd02929805d76e65924040d4c4861bb148915ee5fd7b1ebaf3217c932 (fix5.sha256), fix5.config.buildinfo.
  sysupgrade tar: kernel 7681784 (fix4 7681556), root 16664576 (same as fix4). Root has netconsole.ko and
  nss-wifi-drv.ko.
- Worktree left on ppe-nss-issue62-v4-bench with its build state (build_dir, staging_dir, feeds).

### Open / next step
- Main session: bench fix5.bin per "Round 5 bench". After a pass, ppe-nss-issue62-v4 (without the
  bench picks) replaces julius/ppe-nss by force-push with a <branch>-pre-rebase-<date> backup (not done here).
- v4 rewrote every commit from 58d1e8c9074 on (48 commits); julius/ppe-nss 9f939fe42a6 is no longer an
  ancestor - expected for a squash.
- Queued from the diag, not touched: WCSS DOG_HB crash after a halt with ath11k up; mac80211 WARNs on the
  -EAGAIN vdev refusal while NSS is halted (both read on the bench above).


## Round 5, kreview E (2026-11-29): timed-out boot=0 re-enabled a core left halted, fix6 image

### Mechanism (scratchpad/kreview-tpid-final/E.json, proved against v4 this run)
nss_core_restart() (nss_core.c:981-985): after the 4th fault in NSS_FAULT_WINDOW it sets up=false on purpose,
then nss_wifili_reset(core, true) (:990) returns true while a wifili instance is started (wifili_started is
cleared only by nss_core_halt, :506), so the dead core stays loaded, running=false (nss_core_fault :952),
waiting for the WLAN reset. An echo 0 > boot then reaches nss_boot_set(): nss_wifili_reset(core, true) true
again, the 30 s wait times out, and the v4 -ETIMEDOUT branch wrote up=true unconditionally. The late reset:
nss_wifi_soc_unregister() (nss_wifili.c:299-303 !running -> soc->started=false; :310 (up && running) false,
none started) -> nss_core_stop() halts; the re-register nss_wifi_pdev_register() -> nss_core_resume() (:961,
up now true) -> restart work -> :1000-1001 up && !loaded -> nss_core_boot(): the fault limit is undone.

### Fix (squashed into the owner, 469520ea8d6 -> 78037a297cc)
nss_boot_set() reads up before its write and on -ETIMEDOUT puts that value back (the write did not take
effect). Chosen over "restore only if running": both give up=true for a running core (prior up=1, running=1)
and up=false at the fault limit (prior up=0); for a faulted core below the limit (prior up=1, running=0,
restart waiting for the WLAN reset) restoring the prior value keeps the restart's reboot, so -ETIMEDOUT
means the state is exactly as before the write; and it reads no state that the halt changes concurrently.
Comment rewritten (the old "Still running" was false at the fault limit).

### Branches
- Backups: ppe-nss-issue62-v4-pre-kr-20261129 (d9790bb6123), -v4-bench-pre-kr-20261129 (6c583a0c37f),
  -v4-wip-pre-kr-20261129 (ad3375f29b3).
- ppe-nss-issue62-v4: fixup fdb4ee31c55 autosquashed (GIT_SEQUENCE_EDITOR=true git rebase -i --autosquash
  469520ea8d6~1, 49 commits, no conflict); owner now 78037a297cc, message byte-identical; the two
  Fixes: 469520ea8d61 tags (claim the EDMA block..., stop the firmware's EDMA rings...) retargeted to
  78037a297ccb by an --exec amend; every Fixes: in 78037a297ccb..v4 is an ancestor; per-commit trees
  identical before/after the retag. Top 8343b8a3c15.
  git diff ppe-nss-issue62-v4-pre-kr-20261129 v4 == the fixup's diff (cmp identical; nss_core.c +7 -2).
- ppe-nss-issue62-v4-bench: v4 + the same 2 TEST-ONLY picks, top 27a7a6c3873; git diff v4 bench ==
  the old v4..bench diff; tree == the pre-squash bench+fixup tree.
- ppe-nss-issue62-v4-wip: + 7a486cca0c2 (the same change) + this PROGRESS; tree == v4 + PROGRESS.md.

### fix6 build
- KBUILD_TREE=wt-issue62 tools/nsscheck.sh wt-issue62 (W=1): rc 0, no output. checkpatch --strict --no-tree
  on git diff v4-pre-kr v4: 0/0/0, 21 lines.
- make -j16 package/kernel/nss-wifi-drv/clean + compile V=s (scratchpad/issue62/pkg-fix6.log): rc 0, 0
  "warning:"/"error:" lines; build_dir nss_core.c carries the change (grep 1); nss-wifi-drv.ko 1364536 bytes.
- Image: bash scratchpad/issue62/build.sh wt-issue62 fix6 (make target/linux/clean, make -j16): rc=0, 303 s,
  log scratchpad/issue62/build-fix6.log. DISTRIB_REVISION r0+38674-27a7a6c3873 (root's /etc/openwrt_release).
  /home/juliu/nss-edma/scratchpad/issue62/fix6.bin, 24350992 bytes, sha256
  315ecb6e1084b522785db22adee368b5da908b95a819c78f4f4469b9b0f624b3 (fix6.sha256), fix6.config.buildinfo.
  sysupgrade tar: kernel 7681784, root 16664576 (both as fix5). Root has netconsole.ko (byte-identical to
  fix5's) and nss-wifi-drv.ko (sha256 1a6d1489..., = the ipkg copy built above; fix5's was 691b2202...).

### Open / next step (supersedes the fix5 lines above)
- Main session: bench /home/juliu/nss-edma/scratchpad/issue62/fix6.bin (not fix5.bin) per "Round 5 bench";
  the steps are unchanged. The fault-limit path of the fix is proved by reading, not benched (it needs 4
  core faults within 10 min plus a WLAN reset slower than 30 s).
- After a pass, ppe-nss-issue62-v4 (8343b8a3c15, without the bench picks) replaces julius/ppe-nss by
  force-push with a backup (not done here).


## Round 5 bench: fix6 panics (diagnosis 2026-11-29)

Records: tools/bench/results/slot5-fix6-pstore/20261129-121351-29264073 (boot #9, softlockup at 928 s),
-11ab8d4a (boot #10, hard LOCKUP at 192 s), -115514-3ab07e61 (clean sysupgrade reboot, no panic).
Symbols: addr2line/gdb on wt-issue62 build_dir linux-6.18.64/vmlinux (02:42, the fix6 kernel; fix6.bin 02:47).
Private note (rule 10): nothing sealed was read for this diagnosis.

### Verdict
Both panics are one defect: qca_edma's transmit lock is taken with spin_lock_bh() in the path netpoll calls
with hard IRQs off. Exposed by netconsole (new in fix5/fix6: fix6.config.buildinfo:82 kmod-netconsole=y,
fix4's buildinfo has none) on a kernel with PROVE_LOCKING (fix4 and fix6 buildinfo :26, so TRACE_IRQFLAGS=y).
Not v4/fix6 code; not the TEST-ONLY picks (hang-detect 02d47f1a654 only turns the hang into a panic and the
record; the mock is not on these stacks). The triggers are the two queued items (WCSS firmware crash after a
halt; mac80211 WARNs in the restart), which print a WARN over netconsole. No fixup on v4-wip, no fix7.

### Mechanism, panic 1 (boot #9, CPU1 kworker/1:3, softlockup 928 s)
1. P1-HALT 863 s -> ath11k reset -> WCSS fatal error 894 s (crash #4) -> wifili 203 stopped 895 s ->
   ieee80211_restart_work -> cfg80211_shutdown_all_interfaces -> ieee80211_stop_ap -> WARN at
   driver-ops.h:1038 (902.32 s). The console record stops in the middle of that WARN (902.698, before
   "end trace"): the printing CPU never came back.
2. printk -> netconsole write_ext_msg -> netpoll_send_udp -> br-lan -> lan2 (DSA user, lltx, net/dsa/user.c:2741)
   -> dsa_enqueue_skb -> netpoll_send_skb(eth0): local_irq_save, then HARD_TX_TRYLOCK takes eth0's txq
   _xmit_lock (netpoll.c:338-341; eth0 is not lltx) -> edma_ndo_xmit -> edma_ring_xmit spin_lock_bh(q->tx_lock)
   (qca_edma.c:990) ... spin_unlock_bh (qca_edma.c:1108).
3. __local_bh_enable_ip() (kernel/softirq.c:427-458) with TRACE_IRQFLAGS ends in local_irq_enable(): hard IRQs
   come back on inside netpoll's IRQ-off section. This is the "eth0 enabled interrupts in poll
   (edma_ndo_xmit)" WARN of netpoll.c:356 that every fix6 boot prints when netconsole registers.
4. An interrupt arrives at once (__local_bh_enable_ip+0xbc, softirq.c:458); BH count is 0, so irq_exit runs
   NET_RX: nss_poll_n2h [nss_wifi_drv] -> napi_complete_done -> GRO flush -> br_flood -> lan port ->
   dsa_enqueue_skb -> __dev_queue_xmit(eth0) -> sch_direct_xmit -> HARD_TX_LOCK -> __netif_tx_lock
   (sch_generic.c:384, addr2line of sch_direct_xmit+0x118). XPS maps CPU i to queue i (edma_set_xps,
   qca_edma.c:2577-2584), so both picks on CPU1 land on the same txq: the lock it spins on is the one this CPU
   took in step 2. Self-deadlock with IRQs on -> softlockup 26 s after the WARN -> panic.
   nss_poll_n2h is the NAPI that happened to forward to eth0; any receive path that floods to a LAN port
   does the same.

### Mechanism, panic 2 (boot #10, hard LOCKUP on CPU0 at 192 s, reported by CPU3)
1. P2-HALT 146.1 s -> phy1/phy2 restart requested -> WCSS fatal error 156.87 s ("Assertion
   is_graceful_to_handle failed", WLAN RT0) -> wifili 203 stopped 158.2 s -> "Timeout in receiving vdev delete
   response" -> WARN util.c:2014 ieee80211_reconfig on CPU2 PID 202 (164.725). The console record ends on that
   WARN's first line: the CPU2 flush never returned.
2. 192.036: CPU2's soft lockup dump (only the tail survives: ieee80211_restart_work+0xfc -> ieee80211_reconfig,
   the WARN site) sends the all-CPU backtrace; CPU1 idle, CPU3 in kick_all_cpus_sync() (seccomp BPF JIT)
   waiting for CPU0; CPU0 answers no IPI. CPU3's buddy detector panics first (Hard LOCKUP cpu 0, 192.0448).
3. Reading: CPU2 is stuck as in panic 1 (same WARN-in-restart -> netconsole -> edma path; its top frames are
   cut from the record). CPU0 spins with IRQs off; the printk path that does that in 6.18 is
   console_trylock_spinning() (printk.c:1998 printk_safe_enter_irqsave, :2026-2027 spin on console_waiter
   until the owner hands over), and the owner (CPU2) never does. CPU0's own stack is not in the record (no
   pseudo-NMI), so step 3 for CPU0 is inferred, not read; panic 1's "failed to stop secondary CPUs 0,3" fits
   the same IRQs-off waiters.
4. Also in this boot, 151.3 s CPU0: printk's irq_work flush (wake_up_klogd_work_func in the IPI handler) runs
   netconsole in hard IRQ context: spin_lock_bh there warns at softirq.c:375 and the unlock at :429, and the
   unlock's local_irq_enable() turns IRQs on inside the hard IRQ handler. Same root cause.

### Why the daily does not show the boot WARN
The daily's qca_edma (julius/ppe-wifi-offload) takes the same lock the same way (spin_lock_bh at :1983, unlock
:2108/:2128/:2147, plus :3192 and :3413), and the daily carries netconsole (rule 4). openwrt-ppe/.config has
KERNEL_PROVE_LOCKING unset, so there TRACE_IRQFLAGS is off and spin_unlock_bh() leaves IRQs off; the
re-entry needs a softirq already pending when the unlock runs (do_softirq() -> handle_softirqs() enables IRQs
and runs NET_RX), so the same self-deadlock is possible on the daily but rare. Not shown: that this config is
the one 465290b0437 was built from.

### The fix (not written here: outside v4, belongs to qca_edma)
ndo_start_xmit's documented context is "process with BHs disabled or BH, called with interrupts disabled by
netconsole" (Documentation/networking/netdevices.rst:274-275). Every taker of q->tx_lock runs with BH already
off and the conduit's txq lock held: edma_ring_xmit and edma_tx_flush only from edma_xmit (qca_edma.c:2194,
:2209), reached from ndo_start_xmit or qca_edma_port_xmit, whose one caller ppe_shaper_conduit_xmit holds
__netif_tx_lock (qca_ppe_flow_offload.c:1400-1405) inside the shaper's own ndo_start_xmit. So spin_lock()
/spin_unlock() is correct for every caller and leaves IRQ and BH state alone under netpoll, which removes
steps 3-4 of panic 1 on lockdep and non-lockdep kernels alike. Per datapath.md it goes to #26732
(qca-ppe-wifi-vp) as its own commit, re-checking the daily tree's extra takers (:3192 src_xmit, :3413
port_flush) for a BH-enabled caller first; then a TEST-ONLY pick onto ppe-nss-issue62-v4-bench for fix7.

### Next step (main session)
1. Write the qca_edma tx_lock commit on qca-ppe-wifi-vp (kcheck, checkpatch), pick it TEST-ONLY onto
   ppe-nss-issue62-v4-bench, build fix7 (bash scratchpad/issue62/build.sh wt-issue62 fix7), check that the boot
   no longer prints the netpoll.c:356 WARN.
2. Re-run Round 5 bench on fix7 unchanged (H 3 cycles, P1, P2, #62). Pass for the v4 part as written; H1-H3 on
   boot #9 already show the v4 halt path working: "wifili 203: stopped, reset rc 0" and "Wi-Fi data plane
   restarted" on all three cycles (208.7, 436.6, 720.7 s).
3. Still queued, now the triggers of both panics: WCSS fatal error 4 times in boot #9 and once in boot #10 after
   a halt with ath11k up; mac80211 WARNs (util.c:2014, sta_info.c:1565/1658, driver-ops.h:1038) in the restart
   after "Timeout in receiving vdev delete response" / "failed to give vdev 0 to the NSS firmware: -11".

## tx_lock under netpoll (2026-11-29, agent)
- ppe-nss-issue62-v4-bench: TEST-ONLY daa93d3683b on 27a7a6c3873; backup ppe-nss-issue62-v4-bench-pre-txlock-20261129. Next: bash scratchpad/issue62/build.sh wt-issue62 fix7.
- Mechanism: wt-issue62/PROGRESS.md "Round 5 bench: fix6 panics". Fix on qca-ppe-wifi-vp-nsfix d337e0c8801
  (spin_lock/spin_unlock for q->tx_lock; every taker runs under the conduit txq lock with BH off or IRQs off).
- Checks: KBUILD_TREE=/home/juliu/nss-edma/wt-issue62 bash tools/kcheck.sh <tree> (W=1): vp-nsfix rc 0, wt-issue62 rc 0;
  b7 tree fails only in qca_ppe_flow_offload.c on DSA_TAG_PROTO_QCA_8021Q (wt-issue62's kernel lacks the tagger patch,
  not this change). checkpatch --strict on the vp-nsfix commit: 0/0/0.
- Builds: held at 12:48 (2644M free); coordinator freed wt-hwfp/build_dir, go at ~12:52.
- 12:53 CET: builds started in parallel after the coordinator freed disk (27 GB free): fix7 in wt-issue62 (scratchpad/issue62/build.sh), b8 in prs/work/ppe-8021q detached at 9573fb5429c (.config = b7.config, cmp), log scratchpad/ppe8021q/build-b8.log.
- fix7 build: bash scratchpad/issue62/build.sh wt-issue62 fix7: rc=0, 490 s, 0 error lines (scratchpad/issue62/build-fix7.log).
  scratchpad/issue62/fix7.bin, 24350992 bytes, sha256 aad50cedea9ba3c8fe9fb03def105d3d980ff39d2f6a088f8e4f496081915e1f
  (fix7.sha256, fix7.config.buildinfo). DISTRIB_REVISION r0+38675-daa93d3683b (root's /etc/openwrt_release).
  Check: root has lib/modules/6.18.64/netconsole.ko; qca_edma is built in; build_dir qca_edma.c = worktree (cmp), no
  _bh(&q->tx_lock) left; vmlinux.debug edma_xmit calls _raw_spin_lock/_raw_spin_unlock only (PROVE_LOCKING kernel), no
  _bh lock or __local_bh_enable_ip call. Next: Round 5 bench on fix7.bin; expect no netpoll.c:356 WARN at netconsole start.


# ppe-nss tag_8021q (2026-11-29)

Branch ppe-nss-8021q in wt-issue62, from ppe-nss-issue62-v4 8343b8a3c15 (= julius/ppe-nss, fetched
13:03). ppe-nss-issue62-v4-bench and -wip untouched. Brief: port #26861 (prs/work/ppe-8021q-final,
qca-ppe-8021q-sw-ports-final e5dba753dfe) onto ppe-nss, replacing the qca-etype switch-port handling.

## What ppe-nss carries (read 13:03)

- Base: openwrt main ec619a6d71c. qca-etype is main's (05e79388636 tagger patches 0955/0956,
  b8448e4626a ax89x DTS "qca-etype"); ppe-nss adds no etype code of its own (git grep etype in
  qualcommax files/: none). No qca_ppe switch-port offload on ppe-nss: lan3-8 flows go cpu_xmit
  (#62 fix 31a8c7c8110 puts those on CPU queues 16-27). "ruleset.uc" is the reporter's local
  workaround (issue62-reply.md), not in the tree.
- #26732: ppe-nss carries only 7e2093ba8ad (= #26732 d66a73eca59, GSO short segments). None of
  the VP commits, none of the fixes 6f79acde2ea/d5caca2cbeb/62dfd4a6701/ff37eba3e3f/a293f39f810/
  d337e0c8801 that #26861 names as prerequisites.

## Plan

1. After 7e2093ba8ad (ppe-nss's #26732 place): tx_lock netpoll fix (from TEST-ONLY daa93d3683b,
   message from d337e0c8801), then the five #26732 fixes the feature needs, resolved to ppe-nss.
2. Rebase the 8 commits 728cfc1aac0..8343b8a3c15 on top.
3. Pick the five #26861 commits; resolve against ppe-nss's NSS steering (steer / fw_carries).
4. Checks, image nss8021q, mock bench branch.

Backups: none needed yet (new branch; nothing existing rewritten).

## Branch built (13:16)

ppe-nss-8021q (19 commits on ec619a6d71c's ppe-nss history; 14 above 7e2093ba8ad):
- 20cdafcde7b qca_edma tx_lock netpoll fix (from TEST-ONLY daa93d3683b; message from d337e0c8801,
  takers on ppe-nss: edma_ring_xmit/edma_tx_flush via edma_xmit only)
- 7ee3a672305 namespace fix (6f79acde2ea; VP parts dropped; ppe_flow_fw_carries() refuses a device
  outside init_net, Fixes 4620a8593121, since nss_flow_is_wireless() looks up in init_net, nss_flow.c:326)
- 62cd6933c44 dltag (d5caca2cbeb; ppe-nss's dev_get_by_index_rcu lookup kept)
- d2b3c08ec13 seqlock (62dfd4a6701; ppe_shaper_conduit_flush dropped, #26732-only)
- fe2391666d1 path tags (ff37eba3e3f, clean)
- 53d882d972b C-tag restore (a293f39f810, hand-written for ppe-nss's RX path; set_features -EBUSY
  while edma_shared())
- 8 ppe-nss commits unchanged except 39ce88ae60b (d5a96bc1e19): set_features takes fw_lock like
  the other rebuild callers (edma_shared() asserts it)
- 8c986cd2684 tagger, 5bef3b98f96 packaging (clean picks of final)
- 45e5bd1794d feature: picked from b7 ebaa8536187 (final rebased on the #26732 fixes, 01:55 > final
  01:45, range-diff = base context only); VP/host-qdisc hunks dropped; steer = !data.isw && ...
- fa1f8a2e20e 802.1ad (b7 d08e8f31325, message of final dd2137a2aa3); 6a45353c3cf board (same).
- kcheck W=1 on the fixes stack (before the feature): exit 0, no output.

Decision: no steering of a flow entering by a tag_8021q switch port: nss_flow_ifnum() has no
interface for a qca8k port (nss_flow.c:281-318, -ENODEV) and VLAN without PPPoE is refused
(nss_flow.c:599-601), so the firmware never holds the rule; a steered frame (FWD_BRIDGE to the CPU
port) would come back as an exception. Instead cpu_xmit + SC 17 (host queues, #62).

## Build nss8021q (started 13:17)

cd wt-issue62; make package/kernel/mac80211/clean package/kernel/nss-wifi-drv/clean;
bash ../scratchpad/issue62/build.sh /home/juliu/nss-edma/wt-issue62 nss8021q
(log scratchpad/issue62/build-nss8021q.log)

## Bench plan (AX3600, image from ppe-nss-8021q-bench; not run)

Rules: bench skill, safeflash, dead-man, revision + boot_id before/after, per-core busy/softirq % beside every
throughput (spinners or /proc/stat, say which), `dmesg | grep -cE 'cut here|Oops:|BUG:'` = 0 after each step,
daily restored at the end. Mock: lan2 out of br-lan, dsa_loop (patch 9990, module param stag=1 -> qca-8021ad,
stag=0 -> qca-8021q) as sw1 behind lan2, Pi on lan2 tagging as the switch would (b6dbg interfaces), mock-restore
dead-man armed first. Registers: PORT_PARSING(4) 0x3a002010, PORT_EG_VLAN(4) 0x3a020430, PORT_EG_VLAN(0) 0x3a020420,
firmware ring 0 RXDESC_CTRL 0x3ab39018 (0x1 RX_EN, 0x4 CTAG_REMOVE_EN).

0. Flash; markers: revision, netconsole.ko in rootfs, no "enabled interrupts in poll" WARN, kallsyms has no
   edma_rx_vlan_strip.
1. NSS Wi-Fi up (nss-wifi offload 1, iw dev shows both APs, core boot=1). Read 0x3ab39018 once the core runs.
2. tag_8021q A/B/C/2c/V10 as bench-brief5 section 4, with NSS running: A standalone port v4/v6 down/up;
   B 802.1Q upper VLAN 10 (S-VID + C-VID 10); C VLAN-aware bridge VLAN 10 (S-tag alone); 2c qca-8021q (stag=0),
   upper stays in software; V10 tags on the wire (tcpdump -e on the Pi). Per arm: Mbit/s, HW_OFFLOAD, offload
   uplink line, the three registers before/while/after the port is up.
3. #62 ring ownership vs tag_8021q frames (NSS owns CPU queues 0-15 on ring 0): ARP + ping from the mock port and
   from its VLAN 10 upper while NSS runs. Pass: both answered on the right netdev (sw1 port vs its .10 upper). If the
   upper's frames land on the base port, ring 0 strips the inner C-tag (0x4 set in 0x3ab39018) and the firmware
   does not hand it back: then record and stop, that needs its own fix.
4. Wi-Fi station <-> mock port (Pi netns sta, tools/bench/pi-sta-up.sh): sw port -> station must NOT be steered
   (debugfs flows: oport CPU with an xdev, CPU queues 16-27 counting, NSS exception rx not climbing); station -> sw
   port in software. Throughput + load both ways. Pass: no loss, no stall, dmesg 0.
5. WAN PPPoE VLAN 7 -> station (steered to NSS) with the mock port up (CPU port egress core role set) and down:
   NSS flow counters rise and throughput equal in both. This checks the core role does not change the frames the
   firmware gets.
6. #62 download WAN -> mock port with NSS on and SQM ppe_cake: now leaves PPE port 4 directly (no CPU); with SQM the
   shaped download goes to the CPU on SC 17 (queues 16-19 count). Mbit/s + load.
7. ethtool -K eth0 rxvlan off with NSS running: expect -EBUSY and "the NSS firmware shares the rings"; with NSS
   stopped (debugfs halt): rebuild succeeds, ping through the upper still works, rxvlan back on.
8. Restore the daily, verify revision/boot_id/APs/WAN/dmesg.

## Tester steps (sppmasterspp, RT-AX89X, ppe-nss with this branch)

1. Image from ppe-nss-8021q for asus_rt-ax89x (dsa-tag-protocol qca-8021ad in the DT), hardware flow offload on,
   no ruleset.uc workaround, NSS Wi-Fi offload on as he runs it.
2. `cat /sys/class/net/*/dsa/tagging` -> qca-8021ad on the QCA8337's conduit; `dmesg | grep -iE 'qca8k|dsa|ppe|nss'`.
3. Client on lan7: ping the router untagged and from a VLAN 10 interface (router lan7.10); `tcpdump -i <conduit> -e -nn
   -c 20`: 88a8 vlan 307x outside, 8100 vlan 10 inside.
4. Download and upload lan7 <-> WAN, IPv4 and IPv6, then over lan7.10 and with lan7 in br-lan: throughput,
   `cat /sys/kernel/debug/3a000000.ppe/offload`, `head -40 .../flows`, `grep HW_OFFLOAD /proc/net/nf_conntrack | head`,
   per-core load (top -d 1, 1).
5. Wi-Fi client <-> lan7 with NSS on: both directions work; throughput and the same debugfs dumps.
6. lan6 <-> lan7 in br-lan stays switched in the QCA8337; ARP/ping/ssh work with flows live; dmesg clean.
7. Register dump of the QCA8337 as in the #26861 PR body step 1.


## Round 6: Wi-Fi after halt (2026-11-29, agent)

Worktree for the commits: /tmp/claude-1000/-home-juliu-nss-edma/41935ff6-a55c-40de-a36f-0863679969ad/scratchpad/wt62wip on ppe-nss-issue62-v4-wip (wt-issue62 itself is on ppe-nss-8021q,
building nss8021q; not touched). ath11k source read: backports-7.2 from openwrt/dl with build, subsys, ath,
ath10k, ath11k and nss-wifi patches applied in Makefile order (scratchpad bp/, all applied, no reject).
Records: tools/bench/results/slot5-fix6-pstore/ (boot #9 = -29264073, boot #10 = -11ab8d4a). Rule 10: nothing
sealed read for this round.

### Mechanism 1a: the NSS-requested WLAN reset reconfigures a firmware that was never reset
- The reset the NSS asks for is ath11k's reset_work (900: ath11k_nss_reset -> queue_work(workqueue_aux,
  reset_work)). Upstream queues reset_work only from MHI (mhi.c:317) and debugfs hw-restart (debugfs.c:413);
  AHB crash recovery goes rproc -> QMI SERVER_EXIT/FW_INIT_DONE -> restart_work, never reset_work.
- ath11k_core_reset (core.c:2693-2759): post_reconfigure_recovery -> ath11k_core_halt (forgets vdevs and
  peers on the host only, core.c:2526-2552) + ieee80211_restart_hw for each radio; then it waits up to
  ATH11K_RECOVER_START_TIMEOUT_HZ (20 s, core.h:80) for recovery_start, which ath11k_mac_wait_reconfigure
  (mac.c:6834-6853) completes only when op_start has run for ab->num_radios radios; only then power_down/up.
- Each radio is its own ieee80211_hw (phy1, phy2). ieee80211_restart_work takes rtnl_lock and the wiphy lock
  (main.c:483-485) before ieee80211_reconfig -> drv_start -> ath11k_mac_op_start -> wait_reconfigure, which
  blocks up to ATH11K_RECONFIGURE_TIMEOUT_HZ (10 s, core.h:79) with rtnl held. The second radio's restart work
  waits for rtnl, so the count stays 1 of 2: the first radio's op_start times out after 10 s and its reconfig
  re-adds its vdev and peers to the live, never-reset firmware that still holds them.
- Logs: boot #10 P2: restart requested 146.33/146.37, "vdev 2 on radio 0" 156.64 (10.3 s), WCSS
  "wal_peer_control.c:2904 Assertion is_graceful_to_handle failed" 156.87. Boot #9 H1: 111.67 -> 122.08 ->
  122.31; P1: 883.73 -> 893.93 -> 894.16. Same 10.2-10.3 s and 0.23 s each time (3 of 3).
- Consequences in the same logs: the handshake never completes, so reset_count leaks ("already resetting
  count 2..5"), every later halt waits 20 s for reset_complete plus 20 s for recovery_start (H2: 394.20 ->
  power cycle 435.06; H3: 678.53 -> 719.22), and the late power cycles hit a firmware already recovered.
- Upstream: this handshake is reachable only with num_radios > 1 on reset_work, which upstream never
  combines (PCI targets that use reset_work are single-pdev here); debugfs hw-restart on an IPQ8074 with two
  APs reaches it without NSS. Not sent anywhere (rule 9).

### Mechanism 1b: the WCSS runs while nobody services its data rings (inferred)
- DOG_HB "starvation of task WLAN RT0" at 150.46 and 169.12 (boot #9), each 18.2 s after a WCSS boot (132.26,
  150.92) during which the NSS core was halted (no wifili started); the boot at 169.59 was followed by a
  wifili start at 170.56 and no DOG_HB. With nss_offload the host does not service the rings the NSS owns
  (901), so between a WCSS boot and a wifili start nobody refills RXDMA or reaps REO/TX completion.
- Inferred from timing (2 samples), not from code: the firmware's watchdog logic is not readable.
  Repro that proves it (next slot, fix6/fix7 image, ath11k up, offload on): echo 0 > boot, leave it halted
  120 s; expected on the old code: a DOG_HB about every 18-19 s after each WCSS "is now up". Control: the
  same with the fix below, where the WCSS stays stopped and no fatal error may appear.

### Mechanism 2: mac80211 WARNs while NSS is halted
- With the core halted, nss_wifi_pdev_register -> nss_core_resume returns early (up false), so soc->started
  stays false and nss_wifi_vdev_register returns -EAGAIN (nss_wifili.c:1072-1073). ath11k_mac_op_add_interface
  fails that interface (903, goto err_vdev_del), and inside ieee80211_reconfig every drv_add_interface error
  is WARN_ON(res) (util.c:2014); the reconfig then fails, ieee80211_handle_reconfig_failure marks the chanctx
  not present (util.c:1708-1709), restart_work shuts all interfaces down (main.c:531), and stop_ap ->
  drv_remove_chanctx WARNs (driver-ops.h:1038). sta_info.c:1565/1658 are drv_sta_state errors on the way down
  (ath11k returns the peer-delete error, mac.c:10318-10329, 10370) in the same shutdown.
- No error inside a reconfig is WARN-free (drv_start failure WARNs too, util.c:1956-1961), so a refusal there
  cannot be made acceptable; the reconfig must not run while the NSS cannot take the radios.

### Fix (one design for 1a, 1b and 2)
The NSS asks the WLAN driver to stop its radios and says whether to bring them back:
reset(priv, stop). stop = the core is being stopped or was left halted (nss_wifili_reset: started and !up).
ath11k's NSS glue no longer uses reset_work: its own work (on ab->workqueue, ordered with restart_work)
powers the device down first (rproc stop on AHB: no DMA into the NSS buffers, QMI SERVER_EXIT puts ath11k in
recovery as on a firmware crash); with stop it then tells the NSS the instance has stopped
(nss_wifi_soc_stopped: the same release as an unregister, without withdrawing the instance or its reset
callback) and keeps the device down; without stop it powers up at once. A later reset(priv, false) (boot)
powers a held device up, or power-cycles a running one. Power-up runs ath11k's own crash recovery
(FW_INIT_DONE -> restart_work -> reconfigure_on_crash -> post_reconfigure -> ieee80211_restart_hw), so
mac80211 reconfigures only a fresh firmware, and only after dp_pdev_alloc re-described the rings.
- 1a: no mac80211 restart before the power cycle, no counted handshake: nothing reconfigures a live firmware,
  for any number of radios and either bus.
- 1b: while the core is halted the WCSS is stopped, so no firmware runs on unserviced rings.
- 2: no reconfig while the core is halted (FW_INIT_DONE never arrives), so no add_interface -EAGAIN inside
  one. After a fault below the limit, stop is false: power-up re-describes, nss_core_resume boots the core,
  and vdev_register waits on core->resumed (nss_wifili.c:1062) as before.
- 2, residual: while the device is held down ath11k is in CRASH_FLUSH and every WMI command fails with
  -ESHUTDOWN (wmi.c:319-331); a station that leaves (hostapd inactivity, wifi down) then fails
  drv_sta_state on the way down and mac80211 WARNs (sta_info.c:1565/1658). Fixed in ath11k: a down
  transition is not failed while the firmware is gone (its state went with it; the reconfig re-adds only the
  stations that remain).

## nss8021q built (13:30)
- rc=0. scratchpad/issue62/nss8021q.bin sha256 d74feaa9fb39c7b34f6a7c68d6fe4645f6bad2963910de262673afc552899f6a,
  24371472 bytes, r0+38683-6a45353c3cf (ppe-nss-8021q 6a45353c3cf, no mock). build_dir qca_edma.c and
  qca_ppe_flow_offload.c cmp-equal to the worktree; tag_qca_8021q.c in the kernel (=y in ipq807x config-default);
  netconsole.ko in the rootfs. KBUILD_TREE=wt-issue62 tools/kcheck.sh: exit 0, no output; tools/nsscheck.sh: exit 0.
- checkpatch --strict (driver commits): 0 errors/warnings/checks except "Unknown commit id" (run outside the repo;
  every Fixes hash checked as an ancestor). patchcheck kernel qualcommax: only 0918 (ipq6018 clk) FAILs, untouched by
  this branch; the real prepare applied every patch (build rc 0).
## Bench image build (13:32)
ppe-nss-8021q-bench = ppe-nss-8021q + 82f548af5f2 (pick of 02d47f1a654, panic on lockup) + 61b0447b652 (pick of b7
4323b42ebe4, dsa_loop mock, TEST-ONLY). wt-issue62 now on this branch. make package/kernel/{mac80211,nss-wifi-drv}/clean;
build.sh wt-issue62 nss8021q-bench.

### Code paths checked for the fix (read this run)
- Power-down = what AHB crash recovery does: rproc_shutdown -> rproc_stop(rproc, false) (remoteproc_core.c:2000)
  and crash recovery rproc_stop(rproc, true) (:1788) both stop the subdevices (:1707); the QRTR endpoint going
  away sends the local BYE (net/qrtr/af_qrtr.c:641), which is where ath11k's del_server -> SERVER_EXIT comes
  from (qmi.c:3255-3263); SERVER_EXIT with !is_reset sets CRASH_FLUSH and RECOVERY and runs
  pre_reconfigure_recovery (qmi.c:3296-3301). The BYE -> DEL_SERVER step inside the QRTR name service was not
  read (net/qrtr/ns.c); the bench step below checks it (queues stop, ath11k recovers on power-up).
- Power-up: FW_INIT_DONE with REGISTERED queues restart_work (qmi.c:3323-3328) -> ath11k_core_restart
  (core.c:2675-2691) -> reconfigure_on_crash (IRQs off, dp_pdev_free, dp_free -> nss_wifi_soc_unregister,
  re-init) -> post_reconfigure_recovery -> ieee80211_restart_hw. is_reset stays false, so op_start does not wait
  (mac.c:6838) and nothing is counted.
- 951 (ours, upstream since) already states that AHB crash recovery never runs reset_work; the NSS reset was the
  one AHB user of it.
- Ordering: the work runs on ab->workqueue, the ordered queue restart_work uses (qmi.c:3327), so a recovery
  already queued runs first. ath11k_core_deinit cancels it first; it returns on !REGISTERED or UNREGISTERING
  (ath11k_ahb_remove_prepare sets UNREGISTERING before it cancels restart_work, ahb.c:1354-1356).
- A second power-down at deinit while held: rproc_shutdown returns -EINVAL on a stopped rproc
  (remoteproc_core.c:1990-1994), harmless on AHB. PCI (QCN9074, 918) not checked.
- nss-wifi-drv: nss_wifili_reset() computes stop = started && !up; boot_set(0) writes up=0 before it
  (nss_core.c boot_set), the fault limit writes up=false before it (nss_core_restart). nss_wifi_soc_stopped()
  runs the release half of nss_wifi_soc_unregister() (factored out as nss_wifili_soc_release(), behaviour of
  unregister unchanged) under nss_wifili_lock and leaves used/desc/reset in place, so boot_set(1) ->
  nss_wifili_reset(core, false) reaches the held instance (used && desc.reset; wifili_started false after the
  halt, nss_core.c:506) and the glue powers it up. Lock order unchanged: nss_wifili_lock -> core->lock as in
  unregister; the glue's work holds no ath11k lock when it calls in.

### Commits (ppe-nss-issue62-v4-wip, worktree /tmp/claude-1000/-home-juliu-nss-edma/41935ff6-a55c-40de-a36f-0863679969ad/scratchpad/wt62wip)
- a874e6dc94b fixup! package: nss-wifi-drv: carry more than one wifili instance
  (owner 2bf34e23c74 owns soc_unregister's halt logic and touches both packages, 900 included; 902 only has
  its context refreshed, no later commit touches 900/902, so the autosquash is clean; 918's context, the first
  comment line of ath11k_nss_reset, is kept, so 918 applies unchanged). nss_wifi.h: reset(priv, bool stop),
  nss_wifi_soc_stopped(); nss_wifili.c; 900: ath11k_nss_reset + ath11k_nss_reset_work, ab->nss_reset_work /
  nss_stop / nss_held, INIT_WORK in core_alloc, cancel in core_deinit, prototype in dp.h; 900's header
  paragraph extended. On the squash, add to 2bf34e23c74's message: "A reset stops the radios first and is
  told whether the core will run again; one that will not keeps them stopped until the next boot."
- 2cbfe1e5111 mac80211: ath11k: let a station go down while the firmware is gone (new
  patches/ath11k/959-wifi-ath11k-let-a-station-go-down-while-the-firmware-is-gone.patch; generic ath11k, no
  owner here; upstream candidate, rule 5/9: held for Julius).

### Checks (this run)
- KBUILD_TREE=/home/juliu/nss-edma/prs/work/ppe-8021q bash tools/nsscheck.sh /tmp/claude-1000/-home-juliu-nss-edma/41935ff6-a55c-40de-a36f-0863679969ad/scratchpad/wt62wip: rc=0, no output
  (W=1; wt-issue62's kernel build_dir is being rebuilt by the nss8021q build, so another 6.18.64 tree).
- checkpatch --strict --no-tree on the nss-wifi-drv diff: 0/0/0, 133 lines; on 959: 0/0/0; on the C of 900
  (quilt diff): only the pre-existing "Missing commit description" (quilt diff has none) and a pre-existing
  double blank line at dp.c:1050 (in ath11k_nss_wifi_describe's tail, not this change).
- Patch stack: backports-7.2 + build/subsys/ath/ath10k/ath11k + nss-wifi in Makefile order with patch -p1
  (scratchpad fuzz.sh): no fuzz, no reject, before (baseline) and after. 900 and 902 refreshed with quilt
  (-p ab --no-timestamps --no-index); the other nss-wifi patches keep their pre-existing offsets (as before).
- ath11k compile: the patched backports built out of tree against prs/work/ppe-8021q's linux-6.18.64
  (CPTCFG_ATH11K/AHB/PCI, MAC80211, CFG80211, CFLAGS -I nss-wifi-drv include -DCONFIG_NSS_WIFI_DRV=1, as the
  Makefile passes): all objects compiled, no compiler warning (log scratchpad bpbuild2.log); modpost failed only
  on the nss-wifi-drv symbols (no Module.symvers of it in that build), as expected. dp.o defines
  ath11k_nss_reset_work and references nss_wifi_soc_stopped.

### Not run / not checked
- No image built (tree shared with the nss8021q build); nothing benched.
- The QRTR name service's BYE -> DEL_SERVER path (net/qrtr/ns.c) not read; the bench shows it.
- QCN9074 (PCI) path: power-down/up via MHI and SERVER_EXIT there not read; no hardware.
- NSS fault below the limit (stop=false, power cycle) and the fault limit: no way to fault the core on demand;
  proved by reading only.
- 1b (DOG_HB from unserviced rings) is inferred from timing; repro below.
- A WCSS crash that recovers while a halt is in flight: restart_work (queued first) re-registers with a
  halting core and mac80211's reconfig sees -EAGAIN again; the stop work then powers the device down. Rare
  (needs the two within the same second); queued, not fixed.

### Bench steps (next slot; build with both commits picked onto the image branch;
### make package/kernel/mac80211/clean package/kernel/nss-wifi-drv/clean first)
Precondition as Round 5 (ath11k up, offload=1, both APs, wifili started, a client on each band).
B=/sys/kernel/debug/39000000.nss/boot; R=/sys/class/remoteproc/remoteproc0/state.
1. H x3: `time sh -c "echo 0 > $B"`. Pass: rc 0 in about 2 s or less; dmesg in order: "stopped remote
   processor q6wcss", "wifili 203: stopped, reset rc 0", halt; cat $R = offline; NO "Hardware restart was
   requested", "fatal error received", "already resetting", "cut here".
2. Held 120 s: no q6wcss fatal error, no WARN, $R offline, iw dev still lists phy1-ap0/phy2-ap0. During it:
   `iw dev phy1-ap0 station del <client>`: an ath11k "Failed to remove station" line is fine, no "cut here"
   (959).
3. `echo 1 > $B`: "core 0 booted", "powering up q6wcss", "is now up", then "Hardware restart was requested"
   x2, "Wi-Fi data plane restarted", "vdev 0 on radio 0", "vdev 1 on radio 1", "pdev 1 successfully
   recovered", "pdev 2 successfully recovered", no "cut here"; clients reassociate; ping over each band.
4. P1 and P2 of Round 5 with ath11k loaded, unchanged; same no-WARN, no-fatal-error criteria.
5. Repro for 1a without NSS (proves the handshake defect is ath11k's, rule 2): on the daily (no NSS Wi-Fi),
   both APs up, `echo hw-restart > "/sys/kernel/debug/ath11k/ipq8074 hw2.0/simulate_fw_crash"`. Expected:
   "Hardware restart was requested" x2, about 10 s later a vdev/peer re-add and a WCSS assert or vdev errors,
   then the q6wcss recovery. WCSS recovers by itself (crash recovery); check boot_id unchanged.
6. Control for 1b (inferred): on fix7 (old code) echo 0 > $B, leave 120 s, note each "is now up" and each
   DOG_HB; the inference holds if a DOG_HB follows every WCSS boot by about 18 s while wifili is not started.
Log per-core busy and softirq % beside any throughput run.

### Queued (QUEUE.md)
- Boot window: with nss_offload, ath11k brings the WCSS up before the NSS core starts wifili; if that takes
  longer than about 18 s (1b), the WCSS would DOG_HB. Inferred; boot #9 shows 4.5 s (48.91 -> 53.43).
- Upstream ath11k: ath11k_core_reset's recovery_start handshake cannot complete with num_radios > 1 (step 5
  reproduces it with debugfs hw-restart); and 959's sta_state contract. Both upstream-first (rule 5); list
  patches are Julius's (rule 9).
- The crash-during-halt race above.

### Next step
Main session: pick a874e6dc94b and 2cbfe1e5111 onto the next image branch (with the nss8021q build or
after it), build, bench steps 1-6. After a pass, autosquash a874e6dc94b into 2bf34e23c74 (message line above).

## Round 5 bench: fix7 short run (2026-11-29 14:33-14:41 CET, bench agent)

Image scratchpad/issue62/fix7.bin sha256 aad50ced..., r0+38675-daa93d3683b (fix6 + TEST-ONLY qca_edma tx_lock fix), flashed
from b8 with safeflash (BENCH_LOCK_HELD=1), boot_id 5f32a46a-5db7-4649-974f-e8f604b90f32. Dead-man armed by hand
(touch /root/deadman.armed) before the halts; the box never rebooted. dmesg saved: scratchpad/issue62/slot5-fix7-dmesg-full.txt,
slot5-fix7-p1-timeout-dmesg.txt. Brief: patches/wip/dsa-8021q-ppe-20261128/bench-brief8-fix7.md.

1. Boot: **pass.** "enabled interrupts in poll" WARN 0, cut here 0, q6 fatal 0; netconsole loaded and streaming (a kmsg marker
   reached the Pi's /root/ax3600-wedgelog/kernel.log); qca_edma_fw_claim in kallsyms; offload=1; both APs (phy1-ap0,
   phy2-ap0 ENET5392); "core 0 booted" 53.3 s then "wifili: txdesc".
2. H (one cycle, ath11k loaded, NSS Wi-Fi offload): **NSS halt/boot pass, tx_lock pass, Wi-Fi not back.**
   echo 0: rc 0 in 12.01 s; "wifili 203: stopped, reset rc 0" 115.35 s; boot=0; RXDESC_CTRL(0-3) 0x0/0x20/0x20/0x20 (enable
   clear); QID2RID 0xCDEFCDEF x4. q6 fatal errors within 10 s of the halt: 4 (WCSS crash 114.0 s and 123.9 s). echo 1: rc 0,
   "core 0 booted" 125.8 s, "Wi-Fi data plane restarted" 144.1 s, QID2RID 0x0 0x0 0xCDEFCDEF 0x0000CDEF. PC ping 150/150.
   Between the writes: 6 mac80211 WARNs (sta_info.c:1658 sta_set_sinfo, driver-ops.h:1038, util.c:2014 ieee80211_reconfig)
   printed over netconsole with no lockup and no panic: the fix6 panic path (WARN -> netconsole -> edma_ndo_xmit under
   netpoll) is closed by daa93d3683b.
   Wi-Fi: hostapd "Failed to set beacon parameters", "phy2-ap0: INTERFACE-DISABLED" at 14:36:02 (core halted); after the
   restart both interfaces stay without SSID (still none 3 min later), the Pi station does not associate. Whether fix6's
   three cycles brought the SSIDs back is not in the record.
3. P1 with ath11k loaded: **fail (halt timed out twice).** echo 0: "write error: Operation timed out" after 30.58 s and 30.59 s,
   boot stays 1; the boot write then gets EBUSY against the running core, so the boot window was not exercised. Rebuild
   commands (mtu 1600, -G rx 1024, -L combined 2, --reset dma) during the 3 s: 212/212 and 128/128 EBUSY ("the NSS firmware
   shares the rings"), mtu/rings/channels unchanged (1502/2048/4). Wi-Fi resumed without a boot write each time (restart
   count 2 and 4: fix 2's up-restore path). dmesg at each timed-out request: "ath11k c000000.wifi: already resetting count 3"
   (279.6 s) and "count 6" (402.8 s); no new WCSS crash before 279.6 s (last at 142.5 s).
   P2 with ath11k loaded: **pass.** echo 0 rc 0 in 3.88 s (with "already resetting count 4" at 320.9 s, then "stopped, reset
   rc 0" 321.6 s); right after: RXDESC_CTRL 0-11 0x30 (enable clear), RXFILL 0-3 0, TXDESC 0-19 0, host rx 12-15 0x35, fill 4-7
   1, tx 20-23 1, QID2RID 0xCDEFCDEF x4. P1.3 on the halted core: all four commands rc 0; mtu 1502, rx 2048, combined 4
   restored rc 0. echo 1 rc 0 in 0.12 s, Wi-Fi restarted, QID2RID back. PC ping 400/400, no gap. No new WARN, +2 q6 fatal.
4. #62 NSS-on download through the mock port: **not run.** fix7 has no dsa_loop.ko, and wt-issue62's build_dir no longer
   holds fix7's kernel (uImage.itb rewritten 14:30); a module from another build is not loaded (device.md). Coordinator:
   covered by sppmasterspp's RT-AX89X run on 9f939fe (940/680 Mbit/s, HW_OFFLOAD, 0 queue drops, #62 comment 7248079045).
Totals: cut here 6 (the 6 WARNs), Oops/BUG 0, q6 fatal errors 12 in 7 min.
Diagnosis (inferred from the log, not proven): after the WCSS crash that the first halt causes, ath11k's recovery does
not complete (APs disabled, "already resetting" on every later reset request), so a later halt's wifili reset is
skipped, the instance never unregisters and boot=0 waits NSS_HALT_TIMEOUT. The halt itself works when ath11k takes the
reset (H, P2). Queued with the WCSS-crash item; needs a run that reads ath11k's recovery state after the first halt.
Restore: daily-next-48aba76bcdf.bin (r38656+81-85f3b93570a), boot_id 51c16f4d, verified and promoted 14:46.

## nss8021q-bench built (13:52)
- rc=0. scratchpad/issue62/nss8021q-bench.bin sha256 771e2002af897d4c824039822cb7cded119df9afa672e331720d0c39b14ede58,
  r0+38685-61b0447b652; mock scratchpad/issue62/nss8021q-bench-dsa_loop.ko sha256
  e452268242a805901ccd129d35463ce7913fa689d16d347ca6e72a4a4c4c7d30 (vermagic 6.18.64 SMP mod_unload aarch64, parm stag).
  build_dir drivers cmp-equal to the worktree; rootfs has netconsole.ko, 12-lockup-backtrace.conf; DISTRIB_REVISION matches.
- wt-issue62 left on ppe-nss-8021q-bench (its build_dir is this image's).

## Open
- Not benched (no flash in this brief). Bench plan above; steps 3 (ring-0 C-tag strip under NSS) and 5 (core role vs
  steered WAN->Wi-Fi) answer the two questions code cannot.
- prfix-66-1128 (larena1's "keep CPU port xmit off under NSS") would turn step 4 into a software path; decide when it lands.
- Queued (qca-ppe-flow.md Suspected defects): VLAN-without-PPPoE ingress -> Wi-Fi steered though the firmware refuses it.
- Nothing pushed. ppe-nss (julius/ppe-nss = 8343b8a3c15) is not rewritten; ppe-nss-8021q is a new branch, so no backup needed.
