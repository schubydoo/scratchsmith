# Homebrew formula for the signed scratchsmith binary (Linux only).
#
#   brew install schubydoo/scratchsmith/scratchsmith
#
# scratchsmith packs a prebuilt dynamic *Linux* ELF (glibc, or musl on x86_64 and arm64) into a FROM scratch OCI
# image, so it is Linux-only (Homebrew on Linux / WSL). Version + checksums are
# auto-bumped per release by packaging-bump.yml in the main repo, from the release
# checksums.txt; this tap mirrors that canonical file via sync-formula.yml.
class Scratchsmith < Formula
  desc "Pack a dynamic glibc or musl Linux binary into a minimal non-root scratch container"
  homepage "https://github.com/schubydoo/scratchsmith"
  version "2.11.0"
  license "MIT"

  on_linux do
    on_intel do
      url "https://github.com/schubydoo/scratchsmith/releases/download/v2.11.0/scratchsmith-v2.11.0-linux-amd64.tar.gz"
      sha256 "3c93ab4afece573b17fc612c2c44b1c2cb658c411ec3cc3766bd8d8698f82b5e"
    end
    on_arm do
      url "https://github.com/schubydoo/scratchsmith/releases/download/v2.11.0/scratchsmith-v2.11.0-linux-arm64.tar.gz"
      sha256 "675124922a8a49e414ca8e492af97db9f01c5c50b494f424bc44c60dc3b1ef43"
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
