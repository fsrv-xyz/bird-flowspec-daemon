# The module end to end: a FlowSpec route BIRD learns over BGP becomes a drop rule, also after nftables restarts.
{ module }:
{
  name = "bird-flowspec-daemon";

  nodes.sender = {
    networking.firewall.enable = false;
    networking.interfaces.eth1.ipv6.addresses = [ { address = "2001:db8::1"; prefixLength = 64; } ];
    services.bird = {
      enable = true;
      config = ''
        router id 192.0.2.1;
        flow6 table flowtab6;
        protocol device {}
        protocol static {
          flow6;
          route flow6 { dst 2001:db8:1::/48; next header 17; dport 1900; } {
            bgp_ext_community.add((generic, 0x80060000, 0));
          };
        }
        protocol bgp router {
          local 2001:db8::1 as 65000;
          neighbor 2001:db8::2 as 65000;
          flow6 { import none; export all; };
        }
      '';
    };
  };

  nodes.router = {
    imports = [ module ];
    networking.firewall.enable = false;
    networking.interfaces.eth1.ipv6.addresses = [ { address = "2001:db8::2"; prefixLength = 64; } ];
    networking.nftables = {
      enable = true;
      tables.filter = { family = "inet"; content = "chain flowspec {}"; };
    };
    services.bird = {
      enable = true;
      config = ''
        router id 192.0.2.2;
        flow6 table flowtab6;
        protocol device {}
        protocol bgp sender {
          local 2001:db8::2 as 65000;
          neighbor 2001:db8::1 as 65000;
          flow6 { import all; export none; };
        }
      '';
    };
    services.bird-flowspec-daemon = { enable = true; enableCounter = true; };
  };

  testScript = ''
    def dropped():
        router.wait_until_succeeds("nft list chain inet filter flowspec | grep -q 'udp dport 1900 .* drop$'", timeout=30)

    start_all()
    router.wait_for_unit("bird-flowspec-daemon.service")
    dropped()
    router.succeed("nft list counter inet filter flowspec_dropped")

    router.succeed("systemctl restart nftables.service")
    dropped()
  '';
}
