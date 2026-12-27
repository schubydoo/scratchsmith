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
  version "2.8.0"
  license "MIT"

  on_linux do
    on_intel do
      url "https://github.com/schubydoo/scratchsmith/releases/download/v2.8.0/scratchsmith-v2.8.0-linux-amd64.tar.gz"
      sha256 "94fb335ef9292c763f9276e7d4a89a387aa4634f4ff727590b3dd2ea8cd8c2ed"
    end
    on_arm do
      url "https://github.com/schubydoo/scratchsmith/releases/download/v2.8.0/scratchsmith-v2.8.0-linux-arm64.tar.gz"
      sha256 "16c01d53afb926c1c79974741dadbd6f82d820d99dc3c9e18c5f98b695f02254"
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
