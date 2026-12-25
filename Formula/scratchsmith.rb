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
  version "2.7.4"
  license "MIT"

  on_linux do
    on_intel do
      url "https://github.com/schubydoo/scratchsmith/releases/download/v2.7.4/scratchsmith-v2.7.4-linux-amd64.tar.gz"
      sha256 "7ac85e3e3cadf0764dded13112be4dedd67eb2902d41b8fc76fe476d527cbaa5"
    end
    on_arm do
      url "https://github.com/schubydoo/scratchsmith/releases/download/v2.7.4/scratchsmith-v2.7.4-linux-arm64.tar.gz"
      sha256 "379275efd79ca879d7953bfbcf19e72c576cf87865ba21ab2ccaa71092652e5b"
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
