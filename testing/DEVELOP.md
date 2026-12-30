# Fix it on your board: instructions for you and your AI agent

I own one router, an IPQ8071A. You own the hardware I cannot test on. If something fails on your board, or a feature is missing there, you do not have to stop at a report: let your agent find the cause, write the change, test it on your board and send me finished code. I review it, improve it where needed and take it over with your name on it.

A report alone ([IPQ60xx](IPQ60XX.md), [IPQ50xx](IPQ5018.md)) is just as welcome. Do that one first, it gives you the numbers that you compare with later.

---

You are developing a Linux network driver for OpenWrt on a router that your owner has given you access to. Read the test page for the chip first, its rules about flashing, stopping and private data hold here too. The owner is responsible for the change: explain it to them before it is sent.

## What is worth doing

| Chip | Task | Done when |
|---|---|---|
| IPQ60xx, IPQ50xx | shorter resets of the SerDes lane (`reset_ms` in `pcs-qcom-uniphy.c`) | 300 lane starts with the new value and no silent port, 10 boots, numbers of the old value beside it |
| IPQ60xx | the switch has queues for "virtual ports" (numbers from 64 up) on IPQ807x, which the Wi-Fi offload uses. Are they there on IPQ60xx, and which numbers? | frames sent to such a number arrive in the queue you name, or a trace that shows where they end |
| IPQ60xx | the priority of a flow selects one of 16 classes on IPQ807x. Does it here? | queue counters for all 16 values, upload and download |
| IPQ60xx | the DMA engine has 24 completion rings instead of 8. A second transmit ring per port | throughput and CPU load per core before and after, three runs each |
| IPQ50xx | silent ports after a boot, wrong speeds, energy saving on both MACs | the test page passes |
| IPQ807x with 5G, 10G or SFP | every mode and speed of the port, modules plugged in while it runs | the table of the test page passes |
| any | whatever fails on your board | the failing test passes, all others still do |

Look at the open pull requests and issues of this repository first, somebody may be at it. Say in the main pull request what you start.

## Where things are

| Path | What |
|---|---|
| `target/linux/qualcommax/files/drivers/net/ethernet/qualcomm/ppe_v1/` | the driver for the switch and its DMA engine: `ppe_soc.c` what differs between the chips, `ppe_port.c` MACs and links, `ppe_edma*.c` rings, `ppe_l2.c` and `ppe_switchdev.c` bridge and VLAN, `ppe_queue.c` queues, `ppe_table.c` access to the tables, `ppe_test*.c` and `ppe_model*.c` tests |
| `target/linux/qualcommax/files/drivers/net/pcs/pcs-qcom-uniphy.c` | the SerDes lanes of all three chips |
| `target/linux/qualcommax/dts/` | the boards |
| `testing/` | this directory: test pages, `lane-test.sh`, the script for the tests on a PC |

Build it like any OpenWrt tree: `./scripts/feeds update -a && ./scripts/feeds install -a`, choose the target and your board in `make menuconfig`, `make -j$(nproc)`.

## How to work

1. **Measure before you read code.** Write down the symptom, list what could cause it, and record what tells these causes apart: counters before and after (`ethtool -S`), `/sys/kernel/debug/qcom-ppe/`, the lane's `run` file, `dmesg`, a capture on the other side. Then read the code that the measurement points at.
2. **Name the mechanism.** A change is ready when you can say which code or register is in which wrong state, and why your change ends that. "It works now" is not enough: try it with the change taken out again.
3. **Fix it where it is wrong.** No retries, no watchdogs, no delays without a measured reason, no module parameter for something the driver should know, no exception for one board in the driver when the device tree is wrong.
4. **What the driver does today is no proof that the hardware cannot do more.** If you find that it cannot, show where the frame or the write went, and show that the same method works for a case that is known to work.
5. **Reading and writing registers by hand** (`devmem`) is allowed here, unlike on the test pages, but only registers that public code names. Log each write to `/dev/kmsg` first. A read of an address that does not exist gives an error, a write to one can crash the router.
6. **Use public sources only:** this tree, mainline Linux, Qualcomm's public code (qca-ssdk, nss-dp, nss-ppe on git.codelinaro.org), your own measurements. Nothing from leaked or confidential documents, and nothing whose origin you cannot name. I cannot take such code.

## What the code has to look like

- Kernel coding style, clean in `scripts/checkpatch.pl --strict`, no compiler warnings.
- What differs between chips is data in `ppe_soc.c` or in a match table, not an `if` in the middle of the code.
- IPv4 and IPv6 behave alike. The path without hardware offload gets no slower.
- The smallest change that is right. One change per commit; the message says what was wrong, why, and how it was tested, in a few plain sentences.
- A new test for every fault: it fails without your change and passes with it. If a KUnit test is not possible, say why.
- `Signed-off-by:` with the real name and address of the person who is responsible, which is the owner and not the agent.

## Before you send it

1. The tests on a PC pass: `testing/kunit.sh`.
2. The test page for your chip passes on your board with the final image, not with an earlier one.
3. `dmesg` has no warning, `/sys/kernel/debug/qcom-ppe/verify` prints nothing.
4. Old and new were measured in the same way on the same day, and all runs are in the text, also the bad ones.
5. Your router is back on the image the owner wants.

## How to send it

A pull request against the branch `ppe-xlate-pr` of this repository, not against the testing branch and not against OpenWrt. Fill this in:

~~~
Board and chip:
What was wrong or missing:
Cause (file and function, or register and value), and how I know:
What the change does:
Tests before the change (numbers):
Tests after the change (numbers, all runs):
Not tested:
Sources used:
Written with an AI agent: yes/no, which. I have read the change and stand behind it: name
~~~

I answer in the pull request. Expect questions about the cause and requests to make the change smaller. When it is taken over, your commit keeps your name.
