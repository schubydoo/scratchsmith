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
  version "2.9.3"
  license "MIT"

  on_linux do
    on_intel do
      url "https://github.com/schubydoo/scratchsmith/releases/download/v2.9.3/scratchsmith-v2.9.3-linux-amd64.tar.gz"
      sha256 "d70eb7b00eb4bd61a84754feec22fc207272141dcbe5220fe7e6540801ae43fd"
    end
    on_arm do
      url "https://github.com/schubydoo/scratchsmith/releases/download/v2.9.3/scratchsmith-v2.9.3-linux-arm64.tar.gz"
      sha256 "b88b124e1d8cbe698e77a1c604f07c529d2e96f1a8bf061a1aaf60f65775261d"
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
