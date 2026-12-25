{ config, lib, ... }:
let
  cfg = config.services.bird-flowspec-daemon;
in
{
  options.services.bird-flowspec-daemon = {
    enable = lib.mkEnableOption "bird-flowspec-daemon, which applies the FlowSpec routes of BIRD as rules in the nftables chain inet filter flowspec";
    package = lib.mkOption { type = lib.types.package; description = "The bird-flowspec-daemon package."; };
    enableCounter = lib.mkEnableOption "counters in the nftables rules";
  };

  config = lib.mkIf cfg.enable {
    systemd.services.bird-flowspec-daemon = {
      description = "BIRD FlowSpec routes to nftables";
      wantedBy = [ "multi-user.target" ];
      after = [ "bird.service" "nftables.service" ];
      # A switch starts each unit in a transaction of its own: only a BIRD pulled into this one is waited for. Not requires:
      # a switch that replaces only BIRD would stop the daemon with it and never start it again.
      wants = [ "bird.service" ];
      # Stopping nftables removes inet filter and the daemon's chain; a reload only empties the chain, the daemon fills it again.
      partOf = [ "nftables.service" ];
      startLimitIntervalSec = 30;
      startLimitBurst = 3;
      environment.ENABLE_COUNTER = lib.boolToString cfg.enableCounter;
      serviceConfig = {
        ExecStart = lib.getExe cfg.package;
        Restart = "on-failure";
        RestartSec = "5s";
        Nice = -10;
      };
    };
  };
}
