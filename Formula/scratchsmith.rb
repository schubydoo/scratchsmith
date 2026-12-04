# Homebrew formula for the signed scratchsmith binary (Linux only).
#
#   brew install schubydoo/scratchsmith/scratchsmith
#
# scratchsmith packs a prebuilt dynamic *Linux* ELF (glibc, or musl on x86_64) into a FROM scratch OCI
# image, so it is Linux-only (Homebrew on Linux / WSL). Version + checksums are
# auto-bumped per release by packaging-bump.yml in the main repo, from the release
# checksums.txt; this tap mirrors that canonical file via sync-formula.yml.
class Scratchsmith < Formula
  desc "Pack a dynamic glibc or musl Linux binary into a minimal non-root scratch container"
  homepage "https://github.com/schubydoo/scratchsmith"
  version "2.4.0"
  license "MIT"

  on_linux do
    on_intel do
      url "https://github.com/schubydoo/scratchsmith/releases/download/v2.4.0/scratchsmith-v2.4.0-linux-amd64.tar.gz"
      sha256 "3ad6eaee42d6110a8bfdc9d9565e72ff3f507f16d9ad39c924ce98c83b38c9c5"
    end
    on_arm do
      url "https://github.com/schubydoo/scratchsmith/releases/download/v2.4.0/scratchsmith-v2.4.0-linux-arm64.tar.gz"
      sha256 "e63f56576a08e3130dc8e9e0e93a9c05f3def1d26bc11f9a6038123fc1e9e33f"
    end
  end

  def install
    # The tarball unpacks to a single scratchsmith-v<ver>-linux-<arch>/ directory;
    # Homebrew strips that leading component, so the binary is at the CWD root.
    bin.install "scratchsmith"
  end

  test do
    assert_match "scratchsmith", shell_output("#{bin}/scratchsmith --version")
  end
end
