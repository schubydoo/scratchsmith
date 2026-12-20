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
  version "2.6.4"
  license "MIT"

  on_linux do
    on_intel do
      url "https://github.com/schubydoo/scratchsmith/releases/download/v2.6.4/scratchsmith-v2.6.4-linux-amd64.tar.gz"
      sha256 "11a84311f3c2a6e7eedee93ff31030132640bd5e85b4bf78fda25ba1529a6237"
    end
    on_arm do
      url "https://github.com/schubydoo/scratchsmith/releases/download/v2.6.4/scratchsmith-v2.6.4-linux-arm64.tar.gz"
      sha256 "ed2677305a3b136b87d08f06599010db7176e5ce453cb7a8457ea809f0a5a49d"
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
