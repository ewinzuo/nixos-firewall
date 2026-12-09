# nixos-firewall

NixOS-based firewall/router appliance with a double-VPN privacy stack.

LAN traffic is split by fwmark in `modules/firewall.nix`:

```
LAN web (TCP 80/443, UDP 443) → warp netns → CloudflareWARP (MASQUE) ┐
                                                                     ├→ wg-mullvad (WireGuard) → wan0 → Internet
LAN everything else           ───────────────────────────────────────┘
```

WARP's own MASQUE connection runs over Mullvad, so web traffic is double-tunneled. Sites see the same Cloudflare egress network that carries WARP and iCloud Private Relay, an identity they already trust:

- **Web destinations** see Cloudflare
- **Cloudflare** sees a Mullvad exit IP (not your real IP)
- **Non-web destinations** see a Mullvad exit IP
- **Your ISP** sees only WireGuard to Mullvad
- **Kill switch**: LAN traffic is never forwarded out `wan0` bare, and the host itself may only send DHCP, ICMP and Mullvad WireGuard on `wan0`

Destinations that the WARP client refuses to tunnel (Apple `17.0.0.0/8`, Cloudflare's WARP ingress `162.159.192.0/21`) are kept on the Mullvad-only path. They are listed in the `warp_excluded_v4` set.

## Features

- **nftables firewall**: default-deny WAN input, stateful tracking, bogon filtering, ICMP rate limiting, IPv6 forwarding blocked, TCP MSS clamping
- **Cloudflare WARP** (MASQUE): runs in its own network namespace (`/run/netns/warp`), so its ip rules and nft tables never touch the main netns. A `warp-cli` wrapper runs commands inside that namespace.
- **Mullvad WireGuard**: default egress for LAN and host traffic, and the underlay for WARP. Uses wg-quick-style fwmark routing (`0xca6c`), so it survives WAN gateway changes.
- **Kill switch**: `br-lan → wan0` forwarding is dropped. `cloudflare-warp` is `BindsTo` the Mullvad interface, so it stops when Mullvad stops.
- **Self-healing**: no endpoint route dependency; tunnels recover by themselves after carrier drops and ISP outages
- **Kea DHCP + Unbound DNS**: LAN clients get `192.168.1.100–250` and recursive DNS, forwarded to Quad9 over DNS-over-TLS through Mullvad. Quad9 and the Mullvad endpoint are excluded from WARP so DNS survives a WARP outage.
- **DNS forcing**: all LAN DNS (UDP and TCP 53) is redirected to Unbound, whatever the client is configured to use
- **LAN bridge**: `lan1` (required) plus optional `lan2`/`lan3`, bridged as `br-lan`
- **Kernel tuning**: TCP BBR + `fq`, conntrack and buffer sizing, PMTU probing
- **Setup wizard**: interactive ISO script configures the admin user, NICs and Mullvad
- **Integration tests**: NixOS VM test + 3-VM black-box e2e suite (35 assertions)

## Hardware requirements

- x86_64 machine with 2+ ethernet ports (4 recommended)
- 4GB+ RAM
- Tested with Intel i226-V (igc); also supports i210/i350, 10GbE, Realtek GbE

## Usage

### As a NixOS module (recommended)

Import the firewall into your own flake and provide machine-specific config:

```nix
# flake.nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-25.11";
    nixos-firewall.url = "github:ewinzuo/nixos-firewall";
    nixos-firewall.inputs.nixpkgs.follows = "nixpkgs";
    sops-nix.url = "github:Mic92/sops-nix";
    sops-nix.inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs = { nixpkgs, nixos-firewall, sops-nix, ... }: {
    nixosConfigurations.my-firewall = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        nixos-firewall.nixosModules.default
        sops-nix.nixosModules.sops
        ./hardware-configuration.nix
        ./secrets-config.nix
        { sops.defaultSopsFile = ./secrets/mullvad.yaml; }
      ];
    };
  };
}
```

Then deploy:

```sh
nixos-rebuild switch --flake .#my-firewall --target-host user@firewall-ip --sudo
```

Or use `scripts/deploy.sh`. Before switching, it builds the closure to check assertions, then confirms the target host's age key is a recipient in `.sops.yaml` and can decrypt `secrets/mullvad.yaml`:

```sh
FLAKE_REF=.#my-firewall ./scripts/deploy.sh --target-host user@firewall-ip --sudo
```

### Standalone (ISO install)

Build the ISO, flash it, and run the setup wizard. The ISO pre-caches the system closure, so the install itself runs offline.

```sh
nix build .#firewall-iso
# Flash result/iso/*.iso to USB, boot target machine
/etc/setup-wizard.sh   # admin user, SSH key, NIC roles, Mullvad → /etc/nixos-config/secrets-config.nix
# Partition the disk yourself (labels: "nixos" ext4 root, "boot" vfat ESP)
# and mount it at /mnt. install.sh does not partition.
/etc/install.sh        # nixos-install --flake /etc/nixos-config#firewall, copies config to /mnt/etc/nixos
reboot
```

After first boot, wire up the Mullvad private key with sops. The wizard's copy in `/tmp` is not carried over:

```sh
ssh admin@<firewall-ip> 'cat /etc/ssh/ssh_host_ed25519_key.pub' | ssh-to-age
# add the pubkey to .sops.yaml under &firewall_prod, then:
sops secrets/mullvad.yaml
nixos-rebuild switch --flake .#firewall --target-host admin@<firewall-ip> --sudo
```

Then register WARP. This is a one-time step, because WARP's terms of service must be accepted:

```sh
sudo /etc/setup-warp.sh
```

## Configuration

All machine-specific values are set via `firewall.*` options. See `secrets-config.nix.example`:

```nix
{
  firewall.user = {
    name     = "admin";
    hostName = "my-firewall";
    sshKeys  = [ "ssh-ed25519 AAAA..." ];
  };

  firewall.network = {
    wan0Mac = "aa:bb:cc:dd:ee:01";
    lan1Mac = "aa:bb:cc:dd:ee:02";
    lan2Mac = "";  # optional
    lan3Mac = "";  # optional
  };

  firewall.mullvad = {
    endpoint  = "185.213.154.68";
    port      = 51820;
    serverKey = "...";
    address   = "10.68.1.42/32";
  };

  # Optional: TCP ports to accept inbound on wan0 (default: none)
  firewall.wanAllowedTCPPorts = [ ];
}
```

The build fails with an assertion if `wan0Mac`, `lan1Mac`, `mullvad.endpoint`, `mullvad.serverKey` or `user.sshKeys` is left unset.

The Mullvad private key is managed separately via [sops-nix](https://github.com/Mic92/sops-nix). The age key is derived from the host's SSH ed25519 key. Set `sops.defaultSopsFile` to your encrypted `mullvad.yaml`, which needs a `mullvad-private-key` entry.

SSH listens only on `192.168.1.1:22` (LAN), with key auth only and root login disabled. `sudo` requires a password.

## Network layout

```
Port 1 (wan0)  ── upstream ISP/modem (DHCPv4)
Port 2 (lan1)  ┐
Port 3 (lan2)  ├── bridged as br-lan (192.168.1.1/24)   lan2/lan3 optional
Port 4 (lan3)  ┘
```

Interfaces are renamed by MAC address through systemd `.link` units, so the rest of the config uses stable names.

### fwmarks and routing tables

| mark      | ip rule (priority)            | meaning                                           |
|-----------|-------------------------------|---------------------------------------------------|
| `0xc100`  | → table 60 (6)                | LAN web → veth into warp netns                    |
| `0x100`   | → table 100 (100)             | split routing → `wg-mullvad`                      |
| `0xca6c`  | exempt from 32760             | Mullvad WireGuard underlay → main table (`wan0`)  |
| *(other)* | not `0xca6c` → table 51820 (32760) | default: everything → `wg-mullvad`           |

Priority 32759 (`main suppress_prefixlength 0`) keeps LAN-local destinations on the main table. Priority 5 is reserved for a downstream bare-WAN bypass (`0xc0de`).

## Project structure

```
flake.nix                    Flake: modules, ISO, test VMs
configuration.nix            Base appliance: SSH, packages, watchdog, GC, journald limits
hardware-configuration.nix   Hardware template (users provide their own)
secrets-config.nix.example   Template for machine-specific firewall.* values
setup-warp.sh                One-time WARP registration (MASQUE, tunnel_only)
modules/
  options.nix                Configurable firewall.* options + assertions
  kernel.nix                 TCP BBR + fq qdisc
  network.nix                systemd-networkd: MAC-based renaming, wan0, br-lan bridge
  firewall.nix               nftables rules, sysctl hardening, NAT, kill switch, fwmark split
  dhcp-dns.nix               Kea DHCP + Unbound (DoT to Quad9)
  warp.nix                   WARP in its own netns, veth bridge, split-tunnel exclusions
  mullvad.nix                WireGuard tunnel, fwmark routing, MSS clamp
  sops.nix                   sops-nix secret wiring
scripts/
  setup-wizard.sh            Interactive ISO configuration
  deploy.sh                  nixos-rebuild wrapper with sops preflight
tests/
  firewall-test.nix          Offline NixOS VM test (firewall + client + wan)
  warp-vm.nix                Single-VM live WARP test environment
  e2e/                       3-VM black-box double-tunnel suite (mocha + zx)
```

## Testing

### Offline integration test

```sh
nix build .#checks.x86_64-linux.firewall-test -L
```

### Live WARP VM

```sh
nix build .#warp-test-vm
./result/bin/run-warp-test-vm
# inside the VM (root, no password):
/etc/setup-warp.sh && /etc/test-warp-live.sh
```

### Black-box e2e test

Boots three QEMU VMs (firewall, client, upstream) with real internet and verifies the full double-tunnel stack: WARP netns isolation, Mullvad handshake, client connectivity, exit identity, WAN leak detection (every `wan0` packet must be WireGuard to Mullvad), kill switch, DNS resilience across WARP disconnects, self-healing after a carrier drop, and recovery from a 120s internet outage.

Requires sops-encrypted Mullvad credentials. See `tests/e2e/secrets/mullvad.example.yaml` for the schema.

```sh
# One-time: set up age key and encrypt credentials
nix shell nixpkgs#age nixpkgs#sops
age-keygen -o ~/.config/sops/age/keys.txt
# Add pubkey to .sops.yaml, then:
sops tests/e2e/secrets/mullvad.yaml

# Run (first run ~10min, reruns ~8min)
nix shell nixpkgs#nodejs_22 nixpkgs#sops
cd tests/e2e && npm install
node run-e2e.mjs
```

Requires `nix`, `sops`, `age`, `qemu-system-x86_64` and `ssh`. Writes a JUnit report to `tests/e2e/.runtime/report.xml` (override with `E2E_REPORT_FILE`). To check for flakiness, `node run-stability.mjs [N]` runs the suite N times (default 10).

## License

MIT
