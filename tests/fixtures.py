"""Hand-written approximations of real nmcli / iw / ip output (NOT captured from hardware)."""

# nmcli -t -f IN-USE,BSSID,SSID,MODE,CHAN,FREQ,SIGNAL,SECURITY,RSN-FLAGS,WPA-FLAGS device wifi list
NMCLI_FULL = "\n".join([
    r"*:3C\:84\:6A\:AA\:BB\:01:HomeNet:Infra:36:5180 MHz:82:WPA2:pair_ccmp group_ccmp psk:",
    r" :3C\:84\:6A\:AA\:BB\:02:HomeNet:Infra:6:2437 MHz:70:WPA2:pair_ccmp group_ccmp psk:",
    r":DE\:AD\:BE\:EF\:00\:01:HomeNet:Infra:6:2437 MHz:95:--::",
    r":AA\:BB\:CC\:DD\:EE\:FF:Cafe\: Guest:Infra:11:2462 MHz:40:WPA2 WPA3:pair_ccmp group_ccmp psk sae:",
    r":11\:22\:33\:44\:55\:66:--:Infra:1:2412 MHz:30:WPA1:pair_tkip group_tkip psk:pair_tkip group_tkip psk",
    r":77\:77\:77\:77\:77\:77:Corp:Infra:40:5200 MHz:60:WPA2 802.1X:pair_ccmp group_ccmp 802.1x:",
    "garbage line without enough fields",
    r":not-a-mac:Bad:Infra:1:2412 MHz:10:WPA2::",
    "",
])
IW_DEV = (
    "phy#0\n"
    "\tInterface wlp2s0\n"
    "\t\tifindex 3\n"
    "\t\twdev 0x1\n"
    "\t\taddr aa:bb:cc:dd:ee:ff\n"
    "\t\tssid HomeNet\n"
    "\t\ttype managed\n"
    "\t\tchannel 36 (5180 MHz), width: 80 MHz, center1: 5210 MHz\n"
    "\t\ttxpower 22.00 dBm\n"
    "phy#1\n"
    "\tUnnamed/non-netdev interface\n"
    "\t\twdev 0x2\n"
    "\t\taddr 3a:4b:5c:6d:7e:8f\n"
    "\t\ttype P2P-device\n"
    "\tInterface wlan1\n"
    "\t\tifindex 5\n"
    "\t\taddr 02:00:00:00:00:01\n"
    "\t\ttype monitor\n"
)

IW_PHY0 = (
    "Wiphy phy0\n"
    "\tmax # scan SSIDs: 20\n"
    "\tSupported interface modes:\n"
    "\t\t * IBSS\n\t\t * managed\n\t\t * AP\n\t\t * AP/VLAN\n\t\t * monitor\n\t\t * P2P-client\n"
    "\tBand 1:\n\t\tCapabilities: 0x19ef\n\t\tFrequencies:\n"
    "\t\t\t* 2412 MHz [1] (22.0 dBm)\n\t\t\t* 2467 MHz [12] (disabled)\n"
    "\tBand 2:\n\t\tFrequencies:\n"
    "\t\t\t* 5180 MHz [36] (22.0 dBm)\n\t\t\t* 5260 MHz [52] (22.0 dBm) (radar detection)\n"
    "\tsoftware interface modes (can always be added):\n\t\t * AP/VLAN\n\t\t * monitor\n"
)
IW_PHY1_NO_MONITOR = (
    "Wiphy phy1\n\tSupported interface modes:\n\t\t * managed\n\t\t * AP\n"
    "\tBand 1:\n\t\tFrequencies:\n\t\t\t* 2412 MHz [1] (22.0 dBm)\n"
)

IW_LINK = (
    "Connected to 3c:84:6a:aa:bb:01 (on wlp2s0)\n"
    "\tSSID: HomeNet\n\tfreq: 5180\n\tRX: 123456 bytes (1234 packets)\n\tTX: 12345 bytes (123 packets)\n"
    "\tsignal: -52 dBm\n\trx bitrate: 866.7 MBit/s VHT-MCS 9 80MHz short GI VHT-NSS 2\n"
    "\ttx bitrate: 866.7 MBit/s VHT-MCS 9 80MHz short GI VHT-NSS 2\n\tbss flags: short-slot-time\n"
)

IW_SCAN = (
    "BSS 3c:84:6a:aa:bb:01(on wlp2s0) -- associated\n"
    "\tlast seen: 1234.567s [boottime]\n\tTSF: 123456789 usec (0d, 00:02:03)\n\tfreq: 5180\n"
    "\tbeacon interval: 100 TUs\n\tcapability: ESS Privacy SpectrumMgmt RadioMeasure (0x1111)\n"
    "\tsignal: -48.00 dBm\n\tlast seen: 52 ms ago\n\tSSID: HomeNet\n"
    "\tSupported rates: 6.0* 9.0 12.0* 18.0 24.0* 36.0 48.0 54.0\n\tDS Parameter set: channel 36\n"
    "\tRSN:\t * Version: 1\n\t\t * Group cipher: CCMP\n\t\t * Pairwise ciphers: CCMP\n"
    "\t\t * Authentication suites: PSK\n\t\t * Capabilities: 16-PTKSA-RC 1-GTKSA-RC (0x000c)\n"
    "BSS de:ad:be:ef:00:01(on wlp2s0)\n"
    "\tTSF: 1 usec (0d, 00:00:00)\n\tfreq: 2437\n\tbeacon interval: 100 TUs\n"
    "\tcapability: ESS ShortSlotTime (0x0401)\n\tsignal: -30.00 dBm\n\tSSID: HomeNet\n\tDS Parameter set: channel 6\n"
    "BSS 3a:3a:3a:3a:3a:03(on wlp2s0)\n"
    "\tfreq: 2412\n\tcapability: ESS Privacy (0x0411)\n\tsignal: -70.00 dBm\n"
    "\tSSID: \\xd8\\xb3\\xd9\\x84\\xd8\\xa7\\xd9\\x85\n"
    "\tWPA:\t * Version: 1\n\t\t * Group cipher: TKIP\n\t\t * Pairwise ciphers: TKIP\n"
    "\t\t * Authentication suites: PSK\n"
    "BSS 4c:4c:4c:4c:4c:04(on wlp2s0)\n"
    "\tfreq: 5745\n\tcapability: ESS Privacy (0x0431)\n\tsignal: -61.00 dBm\n\tSSID: SecureCorp\n"
    "\tRSN:\t * Version: 1\n\t\t * Group cipher: CCMP\n\t\t * Pairwise ciphers: CCMP\n"
    "\t\t * Authentication suites: SAE\n"
    "BSS 5d:5d:5d:5d:5d:05(on wlp2s0)\n"
    "\tfreq: 2412\n\tcapability: ESS Privacy (0x0411)\n\tsignal: -80.00 dBm\n\tSSID: OldWep\n"
    "BSS 6e:6e:6e:6e:6e:06(on wlp2s0)\n"
    "\tfreq: 5955.0\n\tcapability: ESS Privacy (0x0411)\n\tsignal: -75.50 dBm\n\tSSID: \\x00\\x00\\x00\n"
    "\tRSN:\t * Version: 1\n\t\t * Group cipher: CCMP\n\t\t * Pairwise ciphers: CCMP GCMP\n"
    "\t\t * Authentication suites: IEEE 802.1X\n"
)

IP_ROUTE_GET = "1.1.1.1 via 192.168.1.1 dev wlp2s0 src 192.168.1.23 uid 1000 \n    cache \n"
IP_ADDR_DEV = "3: wlp2s0    inet 192.168.1.23/24 brd 192.168.1.255 scope global dynamic noprefixroute wlp2s0\\       valid_lft 86000sec preferred_lft 86000sec\n"
IP_O_LINK = (
    "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\\    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
    "2: enp3s0: <BROADCAST,MULTICAST> mtu 1500 qdisc fq_codel state DOWN mode DEFAULT group default qlen 1000\\    link/ether 11:22:33:44:55:66 brd ff:ff:ff:ff:ff:ff\n"
    "3: wlp2s0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DORMANT group default qlen 1000\\    link/ether aa:bb:cc:dd:ee:ff brd ff:ff:ff:ff:ff:ff\n"
    "4: veth1@if5: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1450 qdisc noqueue state UP mode DEFAULT group default\\    link/ether 02:42:ac:11:00:02 brd ff:ff:ff:ff:ff:ff link-netnsid 0\n"
)
IP_O_ADDR = (
    "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n"
    "3: wlp2s0    inet 192.168.1.23/24 brd 192.168.1.255 scope global dynamic noprefixroute wlp2s0\\       valid_lft 86000sec\n"
    "3: wlp2s0    inet6 fe80::1234:5678:9abc:def0/64 scope link noprefixroute \\       valid_lft forever preferred_lft forever\n"
)
