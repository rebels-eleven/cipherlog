# Homebrew tap formula for the cipherlog CLI. Install with
#   brew tap rebels-eleven/cipherlog https://github.com/rebels-eleven/cipherlog
#   brew install cipherlog
# The release workflow (.github/workflows/release.yml) rewrites the version and every sha256 line below (each line
# names its target in the trailing comment) and commits this file to main.
class Cipherlog < Formula
  desc "Create keys for and open cipherlog encrypted app logs"
  homepage "https://github.com/rebels-eleven/cipherlog"
  version "0.1.0-alpha.2"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/rebels-eleven/cipherlog/releases/download/0.1.0-alpha.2/cipherlog-0.1.0-alpha.2-aarch64-apple-darwin.tar.gz"
      sha256 "b9154a0dfbcfd0e91dfc19aab44f9d700a8d9e49d7e5745f4054fa51eacfcc66" # aarch64-apple-darwin
    end
    on_intel do
      url "https://github.com/rebels-eleven/cipherlog/releases/download/0.1.0-alpha.2/cipherlog-0.1.0-alpha.2-x86_64-apple-darwin.tar.gz"
      sha256 "f9c6ff55a90698efe4d444d1cd4d757611c8337fd2a36a534446ceb1bc29f42a" # x86_64-apple-darwin
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/rebels-eleven/cipherlog/releases/download/0.1.0-alpha.2/cipherlog-0.1.0-alpha.2-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "312c3ad2558990536c534043264fbf8d74b5b9a3807daa831b9c643475cec2eb" # aarch64-unknown-linux-gnu
    end
    on_intel do
      url "https://github.com/rebels-eleven/cipherlog/releases/download/0.1.0-alpha.2/cipherlog-0.1.0-alpha.2-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "9fe20dec895e159d173d50ed612505f8d6271e0b5f928de35f75b9460d53892c" # x86_64-unknown-linux-gnu
    end
  end

  def install
    bin.install "cipherlog"
  end

  test do
    assert_equal version.to_s, shell_output("#{bin}/cipherlog --version").strip
    assert_match "cipherlog keygen", shell_output("#{bin}/cipherlog --help")
  end
end
