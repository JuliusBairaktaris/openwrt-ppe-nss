# ppe-switchdev: OpenWrt with routing, shaping and Wi-Fi in the switch of IPQ807x and IPQ60xx

This branch is OpenWrt `main` on Linux 7.3 with a new driver for the switch in Qualcomm's IPQ807x and IPQ60xx. Routers with these chips are the Xiaomi AX3600, Redmi AX6, Linksys MX4300, Dynalink DL-WRX36, GL.iNet GL-AX1800 and others. I run it on an AX3600.

Every port is a network device of its own, and a Wi-Fi interface is a port of the switch like `lan1` or `wan`. The switch needs no firmware, and the NSS cores stay off.

I have proposed the driver to OpenWrt in [openwrt/openwrt#28166](https://github.com/openwrt/openwrt/pull/28166), which has the measurements and the design. [This 3D model](https://ppenss.github.io/how-it-works/) shows the way of a frame step by step.

## What the switch does

- **Routing** of IPv4 and IPv6, with NAT for IPv4, PPPoE and VLANs.
- **Bridging** with VLAN filtering and multicast snooping. For routed multicast (IPTV) the CPU writes the header and the switch makes the copies.
- **Shaping** of upload and download with CAKE's settings: a fair share for each device in the home, and ECN marks or drops when a queue gets long.
- **Wi-Fi**: frames between the switch and an ath11k or ath10k radio, built in or on PCIe, no longer pass the network stack. mac80211 still decides which station sends when, and how much waits in the radio.

The first packets of a connection and what the switch cannot forward take the usual way through the kernel. IPv6 NAT is such a case.

Hardware offload is on after the first boot. This lists the connections that are in the switch, and counts those that it did not take by reason:

```sh
cat /sys/kernel/debug/qcom-ppe/flows
```

## Install

Images are on [ppenss.github.io](https://ppenss.github.io/). To build one yourself:

```sh
git clone -b ppe-switchdev https://github.com/JuliusBairaktaris/openwrt-ppe-nss.git
cd openwrt-ppe-nss
./scripts/feeds update -a && ./scripts/feeds install -a
make menuconfig
make -j"$(nproc)"
```

I rebase this branch often. Update with `git fetch` and `git reset --hard origin/ppe-switchdev`, not with `git pull`.

## Shaping with SQM

In LuCI, open Network → SQM QoS, pick the WAN port as the interface and `ppe_switchdev.qos` as the queue setup script, and set both rates a little below what your line gives. On the command line, with the rates in kbit/s:

```sh
uci set sqm.@queue[0].interface='wan'
uci set sqm.@queue[0].script='ppe_switchdev.qos'
uci set sqm.@queue[0].download='230000'
uci set sqm.@queue[0].upload='90000'
uci set sqm.@queue[0].enabled='1'
uci commit sqm
/etc/init.d/sqm enable
/etc/init.d/sqm restart
```

`tc qdisc show` then has `offloaded` in the lines of `wan` and `ppe-in0`. If it is missing, the switch cannot do one of the options you set, and CAKE runs on the CPU. The other SQM scripts work too, but the CPU then forwards every connection of that interface.

A self-built image needs the packages `sqm-scripts` and `luci-app-sqm`.

## Report a bug

Run `ppe-help` on the router while the fault is there. It writes a report to `/tmp`, without keys, passwords and public addresses. Read it, then [open an issue](https://github.com/JuliusBairaktaris/openwrt-ppe-nss/issues) with the report, what you did, and what happened instead of what you expected.
