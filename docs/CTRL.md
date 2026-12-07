# CTRL — network access control

The **CTRL** tab manages the network *you already run*. It answers two questions
about the devices on your own access point:

1. **Who is on it?** — a live roster, merged from the kernel ARP table, the
   neighbour table and the DHCP lease file.
2. **How much of it do they get?** — block, isolate, throttle or evict them.

The enforcement point is the router itself: a dedicated `iptables` chain and
`tc`/`hashlimit` rules on the phone's AP interface. cyberkit never reaches
into a client device — it does not install anything on it, read its storage,
or push files to it. Everything is enforced at the network boundary you own.

---

## The roster

```bash
python3 cyberkit.py ctrl action=status
```

```
device roster (4)  ap-iface=ap0
MAC                IP               VENDOR       HOST        STATE
c0:f6:c2:ea:f3:e5  192.168.50.1    -            -           -
72:4f:89:b8:b4:49  192.168.50.12   Samsung      galaxy-s21  BLOCKED
a4:2b:b0:11:22:33 192.168.50.14   Xiaomi       -           512kbps
```

Sources are merged and de-duplicated:

| source | what it gives |
|---|---|
| `/proc/net/arp` | MAC ↔ IP for everything the kernel has talked to |
| `ip neigh` | the same plus the neighbour state (`REACHABLE`, `STALE`, `FAILED`) |
| dnsmasq lease file | MAC ↔ IP ↔ hostname for the soft AP's DHCP server |

The AP interface is detected automatically from the soft AP state file, falling
back to an `ap*` interface search. Override it with `iface=`.

`action=watch seconds=60` polls the roster and reports each device the moment
it appears.

---

## Enforcement

All four write to a dedicated iptables chain named `CYBERKIT_CTRL`, which is
hooked into `FORWARD` once and never touches any other rule on the device.

### Block — cut a device off

```bash
python3 cyberkit.py ctrl action=block mac=72:4f:89:b8:b4:49
```

The device keeps its Wi-Fi association and its DHCP lease, but every packet it
sends is dropped. It looks connected and does nothing. This is the same
mechanism a router's parental controls use.

```bash
python3 cyberkit.py ctrl action=allow mac=72:4f:89:b8:b4:49
```

### Isolate — cut a device off from the LAN, not from the internet

```bash
python3 cyberkit.py ctrl action=isolate mac=72:4f:89:b8:b4:49
```

Because the rule lives in `FORWARD`, traffic addressed to the router itself
still gets through: the isolated device keeps its gateway, DNS and internet,
but it cannot reach any other device on the network.

### Quota — cap a device's bandwidth

```bash
python3 cyberkit.py ctrl action=quota mac=72:4f:89:b8:b4:49 kbps=512
```

Two mechanisms are attempted:

* **`tc` ingress policing** — a true byte-rate cap, used when the kernel
  exposes the filter classes cyberkit needs.
* **`iptables hashlimit`** — a packet-rate cap. This is the fallback that
  actually runs on most Android kernels, where `tc` flower filters are
  unavailable (`RTNETLINK answers: Invalid argument`).

Both are installed when the kernel allows it. The packet budget is derived from
the byte budget assuming ~800-byte packets.

`kbps=0` clears the quota.

### Kick — evict a device

```bash
python3 cyberkit.py ctrl action=kick host=galaxy-s21
```

Removes the neighbour entry, so the device has to re-resolve and re-associate.
It will come back — use `block` if you want it to stay away.

---

## Policy persistence

Rules are stored in `~/.cyberkit/acl.json`:

```json
{
 "blocked": ["72:4f:89:b8:b4:49"],
 "quota_kbps": {"a4:2b:b0:11:22:33": 512},
 "isolated": []
}
```

```bash
python3 cyberkit.py ctrl action=rules    # show the current policy
python3 cyberkit.py ctrl action=flush    # clear every rule
```

The file is written `0600` and handed back to the calling user even when the
write happened in a root-elevated child, so the unprivileged process can
always update it.

> The iptables rules live in the kernel and do **not** survive a reboot.
> Re-apply the policy after a restart — or add a `ctrl action=block` call to a
> boot script.

---

## Portal enrolment

`captive` shows the devices that joined your captive portal and their policy
state:

```bash
python3 cyberkit.py captive action=status
python3 cyberkit.py captive action=list
```

Identification only — the enrolment flow records the MAC, address and hostname
the network already exposes, and no credentials.

---

## Requirements

| | |
|---|---|
| root | **required** for block / allow / isolate / quota / kick / flush |
| `iptables` | in the Termux `root-repo` package, or present in the ROM |
| `tc` | optional — only for true byte-rate caps |
| AP interface | auto-detected; set `iface=` to override |

Without root, `action=status`, `action=roster` and `action=watch` still work —
the roster needs no privileges at all.

---

## What this is not

This tab controls **traffic on a network you operate**. It is not a remote
access tool:

* it does not install an agent on any device
* it does not read a device's storage, files or camera
* it does not send commands to a client
* it does not touch devices outside the network boundary you control

If you need to manage your own enrolled fleet, use Android Enterprise MDM — it
is the supported, consent-based version of the same idea. cyberkit's CTRL tab
is for the network layer: who is on it, and what they get.
