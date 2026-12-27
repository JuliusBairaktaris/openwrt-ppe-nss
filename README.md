# OpenWrt with PPE and NSS hardware offload for IPQ807x and IPQ60xx

openwrt-ppe-nss is OpenWrt `main` on Linux 7.3 with hardware offload for Wi-Fi 6 routers built on Qualcomm IPQ807x and IPQ60xx, such as the Xiaomi AX3600, Redmi AX6, Linksys MX4300, Dynalink DL-WRX36 and GL.iNet GL-AX1800. NAT, PPPoE, VLANs, bridging and SQM run in the switch. Wi-Fi runs on the NSS cores, or on the CPU with an ath11k that has airtime queue limits (AQL) and merges TCP segments.

**[Download the image for your router: ppenss.github.io](https://ppenss.github.io/)**

## Two flavours

Both flavours forward wired traffic in the PPE, the packet engine in the SoC's switch. They differ in what forwards Wi-Fi.

| | [`ppe-nss`](https://github.com/JuliusBairaktaris/openwrt-ppe-nss/tree/ppe-nss) | [`ppe-wifi-offload`](https://github.com/JuliusBairaktaris/openwrt-ppe-nss/tree/ppe-wifi-offload) |
|---|---|---|
| Wi-Fi runs on | the NSS cores, with Qualcomm's NSS firmware | the CPU, with ath11k; the PPE routes and translates the flows |
| Router CPU for one fast Wi-Fi client | 1.2-1.7 % at 847-940 Mbit/s | 14-18 % at 752-915 Mbit/s |
| Choose it for | the lowest CPU load, 802.11s mesh, PCIe radios, cellular modems, 464XLAT | low Wi-Fi latency under load, CAKE on every flow, no NSS firmware |
| SQM script | `hw_ppe.qos` | `ppe_cake.qos` |

The numbers are from a Xiaomi AX3600; [Benchmarks](https://github.com/JuliusBairaktaris/openwrt-ppe-nss/wiki/Benchmarks) has the setup and every flow class.

## Features

The cells name what does the work: the PPE, the NSS cores or the CPU. ✓ means present, – means absent. The `ppe-nss` column applies with its Wi-Fi offload on, which is the default.

| Feature | OpenWrt `main` | `ppe-wifi-offload` | `ppe-nss` |
|---|:-:|:-:|:-:|
| **Wired** | | | |
| IPv4/IPv6 routing, IPv4 NAT, PPPoE, 802.1Q VLAN | PPE | PPE | PPE |
| Bridging, VLAN filtering, IGMP/MLD snooping | PPE | PPE | PPE |
| Hardware flow offloading on after install | – | ✓ | ✓ |
| SQM in the switch, no CPU cost (`hw_ppe.qos`) | – | PPE | PPE |
| CAKE on offloaded flows (`ppe_cake.qos`) | – | ✓ | wired flows only |
| Other SQM scripts shape offloaded flows | – | ✓ | – |
| LuCI page for the hardware queues (PPE QoS) | – | ✓ | ✓ |
| PPPoE transmit on several cores without a common lock | – | ✓ | ✓ |
| 464XLAT connections | CPU | CPU | NSS |
| Connections over a USB or built-in cellular modem | CPU | CPU | NSS |
| ASUS RT-AX89X ports lan3 to lan8 | CPU | CPU | PPE |
| **Wi-Fi** | | | |
| Data path of the SoC radios (ath11k) | CPU | CPU | NSS |
| Routing and NAT of Wi-Fi flows | PPE | PPE | NSS |
| Connections of PCIe radios (QCN9074, QCA9887, QCA9984) | CPU | CPU | NSS |
| 802.11s mesh | CPU | CPU | NSS, firmware 11.4 |
| Routed multicast (IPTV) to Wi-Fi | CPU | CPU | NSS |
| WDS (4-address) links and stations on RADIUS or per-passphrase VLANs, offloaded | – | ✓ | NSS |
| Airtime queue limits (AQL) and airtime fairness | – | ✓ | – |
| TCP segmentation (TSO) in the radio on IPQ807x, merged receive | – | ✓ | – |
| Wi-Fi interrupts spread over all cores | – | ✓ | – |
| Background radar detection (zero-wait DFS, ETSI) | – | ✓ | – |
| Per-station retries, drop reasons and airtime statistics | – | ✓ | – |
| **System** | | | |
| Linux kernel | 6.18 | 7.3 | 7.3 |
| NSS firmware | none | none | 12.5 and 11.4 |
| Crash log kept over a reboot (IPQ807x) | – | ✓ | ✓ |
| Diagnostic report for bug reports (`ppe-help`) | – | ✓ | ✓ |
| Release images that update themselves, with a kernel module feed (`ppe-update`) | – | ✓ | ✓ |

OpenWrt `main` has the PPE offload since [openwrt/openwrt#24806](https://github.com/openwrt/openwrt/pull/24806); it is off there until `flow_offloading_hw` is set. The [feature list on ppenss.github.io](https://ppenss.github.io/#features) also names the smaller fixes.

## Install

1. Install stock OpenWrt from the [device page](https://openwrt.org/toh/start) of your router. There is no factory image here.
2. Find the router on [ppenss.github.io](https://ppenss.github.io/), pick a flavour and download the sysupgrade image.
3. Flash it in LuCI under System → Backup / Flash Firmware.

Hardware offload is on after the first boot. Wi-Fi is off until you set a key. `ppe-update` (System → Firmware update) moves the router to the newest image of its flavour and keeps settings and added packages.

Check that connections are in hardware:

```sh
grep -c HW_OFFLOAD /proc/net/nf_conntrack
```

## How it works

| Traffic | Kernel interface | Driver |
|---|---|---|
| Routed and translated flows | nftables flowtable (`flow_offloading_hw`) | `qca_ppe` |
| Bridging, VLANs, multicast snooping | switchdev | `qca_ppe` |
| Shaping, queues, classifiers | tc, DCB | `qca_ppe` |
| Wi-Fi on `ppe-nss` | nftables flowtable, bridge conntrack, multicast routing | `nss-wifi-drv`, ath11k |
| Wi-Fi on `ppe-wifi-offload` | mac80211, nftables flowtable | ath11k, `qca_ppe` |

`qca_edma` and `qca_ppe` are OpenWrt's drivers, by Ansuel, blogic and robimarko, with my offload work. The PPE needs no firmware. `nss-wifi-drv` is a small host driver that boots the NSS firmware and hands it the ath11k rings. There is no `qca-nss-drv`, no ECM, no NSS qdisc, no `qca-nss-dp` and no `qca-ssdk`.

## Questions

### What is the difference between the PPE and the NSS?

The PPE is the packet engine in the switch of an IPQ807x or IPQ60xx SoC. It forwards between ethernet ports without firmware. The NSS cores are separate network processors in the same SoC; they run Qualcomm's closed firmware and can also forward Wi-Fi.

### Does SQM work with hardware offload?

Yes. `hw_ppe.qos` shapes in the switch. `ppe_cake.qos` runs CAKE on the CPU while the PPE keeps routing and translating. See [SQM and QoS](https://github.com/JuliusBairaktaris/openwrt-ppe-nss/wiki/SQM-and-QoS).

### Which traffic stays on the CPU?

NAT66 and hairpin NAT (a LAN client that reaches a LAN server by the public address) have no form in the PPE's flow table. The wiki lists the limits for [wired](https://github.com/JuliusBairaktaris/openwrt-ppe-nss/wiki/Wired-Offload) and [Wi-Fi](https://github.com/JuliusBairaktaris/openwrt-ppe-nss/wiki/Wi-Fi-Offload) traffic.

### Can I turn the NSS Wi-Fi offload off?

Yes, on `ppe-nss`:

```sh
uci set nss-wifi.general.offload='0'; uci commit nss-wifi; reboot
```

### Which routers are supported?

There are images for 42 IPQ807x and 24 IPQ60xx devices, [listed in the builder README](https://github.com/JuliusBairaktaris/Qualcommax_NSS_Builder#supported-routers). I develop and test on the Xiaomi AX3600; reports from other boards are welcome. IPQ50xx has no images.

## Build

This builds an image for the device picked in `menuconfig`, under Qualcomm Atheros 802.11ax WiSoC-s.

`ppe-nss`:

```sh
git clone -b ppe-nss https://github.com/JuliusBairaktaris/openwrt-ppe-nss.git
cd openwrt-ppe-nss
cp feeds.conf.default feeds.conf
echo "src-git nss https://github.com/JuliusBairaktaris/nss-packages.git;ppe-nss" >> feeds.conf
./scripts/feeds update -a && ./scripts/feeds install -a
cat seeds/qualcommax-nss-wifi.seed >> .config
make menuconfig
make -j"$(nproc)"
```

`ppe-wifi-offload`:

```sh
git clone -b ppe-wifi-offload https://github.com/JuliusBairaktaris/openwrt-ppe-nss.git
cd openwrt-ppe-nss
./scripts/feeds update -a && ./scripts/feeds install -a
make menuconfig
make -j"$(nproc)"
```

The [builder](https://github.com/JuliusBairaktaris/Qualcommax_NSS_Builder#build-it-yourself) holds the package selection of the release images.

Both branches are rebased often. Update with `git fetch origin && git reset --hard origin/<branch>`, not `git pull`.

## Branches and repositories

| Where | Contents |
|---|---|
| `ppe-nss` | The default branch: OpenWrt `main`, Linux 7.3, the PPE work and the NSS Wi-Fi offload |
| `ppe-wifi-offload` | OpenWrt `main`, Linux 7.3, the PPE work and the ath11k series, without NSS |
| `nss-edma-rework` | Archived: the vendor stack with `qca-nss-drv` and ECM. Final state: tag `archive/nss-edma-rework-final` |
| [Qualcommax_NSS_Builder](https://github.com/JuliusBairaktaris/Qualcommax_NSS_Builder) | Builds and publishes the images of both flavours |
| [nss-packages](https://github.com/JuliusBairaktaris/nss-packages) | The feed with the NSS firmware for `ppe-nss` |

## Help and bug reports

The [wiki](https://github.com/JuliusBairaktaris/openwrt-ppe-nss/wiki) covers installation, each part of the offload, SQM and IPTV. Ask questions in the [OpenWrt forum thread](https://forum.openwrt.org/t/qualcommax-nss-build/148529). File bugs in the [issue tracker](https://github.com/JuliusBairaktaris/openwrt-ppe-nss/issues) with the output of `ppe-help`.

## Acknowledgements

- [Christian Marangi (Ansuel)](https://github.com/Ansuel), [John Crispin (blogic)](https://github.com/blogic) and [Robert Marko (robimarko)](https://github.com/robimarko) for the EDMA and PPE drivers and the qualcommax target.
- [qosmio](https://github.com/qosmio/openwrt-ipq) for the NSS firmware packaging.
- Mihai Vultur, Christian Martinez, Zheng Zhang, sppmasterspp and larena1 for code in `nss-wifi-drv` and the NSS offload of ath11k.
- John Audia (graysky2) for the generic Linux 7.3 port.

## Support

[GitHub Sponsors](https://github.com/sponsors/JuliusBairaktaris) or [PayPal](https://paypal.me/JuliusBairaktaris).

## License

GPL-2.0, see [COPYING](COPYING). The NSS firmware keeps its own license.
