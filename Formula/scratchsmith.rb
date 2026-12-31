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
  version "2.9.5"
  license "MIT"

  on_linux do
    on_intel do
      url "https://github.com/schubydoo/scratchsmith/releases/download/v2.9.5/scratchsmith-v2.9.5-linux-amd64.tar.gz"
      sha256 "093e27ab667530106d9869202ed433cad28659c6fd542df42e51f06b986d3621"
    end
    on_arm do
      url "https://github.com/schubydoo/scratchsmith/releases/download/v2.9.5/scratchsmith-v2.9.5-linux-arm64.tar.gz"
      sha256 "f9ec582f7efcb3f9b1cf55cce45f0d3a202cec3c8f6bebaefe62bdbb31a6c816"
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
