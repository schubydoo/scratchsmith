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
  version "2.6.5"
  license "MIT"

  on_linux do
    on_intel do
      url "https://github.com/schubydoo/scratchsmith/releases/download/v2.6.5/scratchsmith-v2.6.5-linux-amd64.tar.gz"
      sha256 "9f6bfbf529e201ee3952a07f9015b87382f97f9ba295ab1ac3790e1dbf3cf1f3"
    end
    on_arm do
      url "https://github.com/schubydoo/scratchsmith/releases/download/v2.6.5/scratchsmith-v2.6.5-linux-arm64.tar.gz"
      sha256 "b0328a1bfdc1f74e7034a3733b7ff725ff1b6b55d04d59be131bfd6bcfff6c0e"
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
