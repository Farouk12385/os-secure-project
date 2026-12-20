{ pkgs ? import <nixpkgs> { } }:

pkgs.mkShell {
  nativeBuildInputs = with pkgs; [
    gcc
    pkg-config
    gnumake
    strace
  ];

  buildInputs = with pkgs; [
    libseccomp      # seccomp.h + libseccomp.so
    libapparmor     # <sys/apparmor.h>, only needed for the AppArmor option
  ];
}
