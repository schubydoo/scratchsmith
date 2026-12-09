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
  version "2.5.0"
  license "MIT"

  on_linux do
    on_intel do
      url "https://github.com/schubydoo/scratchsmith/releases/download/v2.5.0/scratchsmith-v2.5.0-linux-amd64.tar.gz"
      sha256 "8db6a992db7ad211f315a4fb329aeb260deffce936c1ddd9e951a559aebd3b7a"
    end
    on_arm do
      url "https://github.com/schubydoo/scratchsmith/releases/download/v2.5.0/scratchsmith-v2.5.0-linux-arm64.tar.gz"
      sha256 "01fe1a4d6fbb29bcd0a02e0ec14a10e2deb52e21b92de145688d57671ad61ee3"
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
