# Testing the new Ethernet driver on an IPQ60xx router

This page can be followed by hand or handed to an AI agent that has SSH access to the router. It takes about an hour, most of it waiting.

**Before you start, check for yourself:** you can bring your board back without its running system (U-Boot recovery, TFTP or a serial console; see your board's page in the OpenWrt wiki), and nobody depends on the router for the next hour.

---

You are testing a new Ethernet driver on an OpenWrt router with a Qualcomm IPQ60xx. The driver was developed on an IPQ8074, whose author cannot measure anything on an IPQ60xx. What counts is what your board really does. Report numbers and log lines as they are. A failed test is a useful result, a guessed one is not.

## Rules

1. Ask the owner before you flash and before every reboot. Install images only with `sysupgrade`. Never use `mtd`, `ubiformat`, `fw_setenv` or `devmem`.
2. Stop and report if the router does not come back within five minutes, if `dmesg` contains `Oops`, `BUG:` or `cut here`, or if a step does something this page does not describe. Do not try to repair the driver.
3. The Ethernet ports lose their link during test 3. Work over Wi-Fi or start the command in the background as shown.
4. Run each command as written. If you have to change one, write down the changed command.
5. Leave these out of everything you post: MAC addresses, public IP addresses, Wi-Fi names and keys, PPPoE user names, serial numbers, host names. Replace them by `<removed>`.

## 1. Save the old state

    sysupgrade -b /tmp/backup.tar.gz
    cat /tmp/sysinfo/board_name; . /etc/openwrt_release; echo "$DISTRIB_REVISION"; uname -r

Copy the backup to your computer, and keep the image that runs now. Then flash the test image for your board with `sysupgrade`, settings are kept. To go back at the end, flash the old image the same way.

## 2. Does every port work?

Put one device behind every port you can. Note port and IP address of each, for example `lan1:192.168.1.10`.

    for p in /sys/class/net/*/phys_port_name; do d=${p%/*}; d=${d##*/}; echo "$d $(cat /sys/class/net/$d/carrier 2>/dev/null) $(cat /sys/class/net/$d/speed 2>/dev/null)"; done
    dmesg | grep -iE 'ppe|uniphy|calibration|stuck|Link is'
    cat /sys/kernel/debug/qcom-ppe/verify

`verify` prints nothing when the switch chip holds what the driver wrote. Then ping every device, from the router and between two devices on different ports.

Reboot ten times. After each boot wait until the router answers, ping every device ten times and note which ports are silent. A port with a link and without answers is the fault this test looks for.

## 3. How long do the resets of the SerDes lanes have to be?

The driver resets the lane between the switch chip and the PHYs with pauses of 100 ms, because that is what Qualcomm's code does on this chip. On the IPQ8074 1 ms is enough: no silent port in 180 starts with 0.1, 1 and 10 ms. The test image can restart a lane with any length.

    ls /sys/kernel/debug/uniphy/
    cat /sys/kernel/debug/uniphy/*/run

Take `lane-test.sh` from this directory to `/tmp` on the router. If the WAN port is on the lane, take the WAN interface down first (`ifdown wan`), so that the provider does not see hundreds of logins.

**The lane with the four or five copper ports** (a QCA8072 or QCA8075, mode psgmii or qsgmii):

    LANE=7a00000.ethernet-pcs sh /tmp/lane-test.sh 50 "10 100 1000 10000 100000" lan1:192.168.1.10 lan2:192.168.1.11 </dev/null >/tmp/lane.out 2>&1 &

Name every port that has a device. Wait until `/tmp/lane.log` ends with the lines that begin with `RESULT`. If the time after "soft reset" is about 1 us for a length, the chip did not notice a reset that short.

Then show that this test can fail at all: leave out the reset of the PHY behind the lane. On the IPQ8074 this gives a silent port in one start of thirteen.

    STEPS=5 OUT=/tmp/lane-control.log LANE=7a00000.ethernet-pcs sh /tmp/lane-test.sh 100 "100000" lan1:192.168.1.10 lan2:192.168.1.11 </dev/null >/tmp/lane.out 2>&1 &

**The lane with one port** (a QCA8081 at 2.5 Gbit/s or a 5G/10G PHY), if the board has one. The PHY has to start again after the lane, so the port goes down and up in every round:

    LANE=7a10000.ethernet-pcs OUT=/tmp/lane1.log AFTER="ip link set wan down; ip link set wan up" sh /tmp/lane-test.sh 20 "1000 5000 20000 100000" wan:192.168.1.12 </dev/null >/tmp/lane1.out 2>&1 &

Put the name of that port in place of `wan` and a device with a fixed address behind it.

## 4. Speed, link modes, energy saving

Use `iperf3` between two computers, not on the router. One run of 10 seconds each, both directions (`-R`).

| Test | Note |
|---|---|
| two LAN ports in the bridge | Mbit/s, retransmits, CPU of the router (`top -bn1` in the middle) |
| LAN to WAN with hardware offload off, then on (`uci set firewall.@defaults[0].flow_offloading_hw=0` or `1`, `uci commit firewall`, `/etc/init.d/firewall reload`) | the same |
| every port at each speed it has (`ethtool -s lan1 autoneg on advertise 0x020` for 1000, `0x008` for 100, `0x002` for 10, `0x800000000000` for 2500) | speed in `ethtool lan1`, ping loss of 100 pings |
| `ethtool --show-eee lan1`, then `ethtool --set-eee lan1 eee on`, 100 pings, `eee off` | loss, and whether it says "supported" |

After each block: `dmesg | grep -cE 'cut here|Oops|BUG:'` has to print 0.

## 5. The report

Post this as one comment in the pull request. Keep the headings, write "not tested" where something was not possible.

~~~
Board (and SoC: IPQ6000, IPQ6010, IPQ6018):
Image (revision, kernel):
Ports: name, PHY, speed, works yes/no:
Ten boots: silent ports per boot:
verify: empty or its lines:
Lane tests: all lines that begin with "#" or "RESULT" from /tmp/lane.log, /tmp/lane-control.log and /tmp/lane1.log:
Speeds: table of test 4:
dmesg: lines with ppe, uniphy, calibration, stuck, warnings with their call trace:
Anything that was worse than with the old image:
~~~
