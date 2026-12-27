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
  version "2.7.7"
  license "MIT"

  on_linux do
    on_intel do
      url "https://github.com/schubydoo/scratchsmith/releases/download/v2.7.7/scratchsmith-v2.7.7-linux-amd64.tar.gz"
      sha256 "5e5db5d7375282fc69421f1204dc70fd7d1c04a762ac8bf516a190e127b0cdec"
    end
    on_arm do
      url "https://github.com/schubydoo/scratchsmith/releases/download/v2.7.7/scratchsmith-v2.7.7-linux-arm64.tar.gz"
      sha256 "5b0ccf03f3f37bf086e07c1dd1218623be9867bb6b72582b4abeb7124ad7232a"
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
