{ lib, buildGoModule, version }:
buildGoModule {
  pname = "bird-flowspec-daemon";
  inherit version;
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [ ../go.mod ../go.sum ../main.go ../internal ];
  };
  vendorHash = "sha256-RB0olfNbn1zkKFwIadqZt/TLsvwvfHWogw/6rtWuGIQ=";
  ldflags = [ "-s" "-w" ];
  meta.mainProgram = "bird-flowspec-daemon";
}
