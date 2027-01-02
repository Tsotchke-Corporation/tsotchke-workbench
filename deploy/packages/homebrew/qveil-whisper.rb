cask "qveil-whisper" do
  version "1.6.9"
  sha256 "67c6785ebb3b758f55c19fec51b54d09e4c942623337c917453781397e3f026e"

  url "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/download/v#{version}/Q-Veil-Whisper-v#{version}-macos-arm64.app.zip",
      verified: "github.com/Tsotchke-Corporation/tsotchke-workbench/"
  name "Q-Veil Whisper"
  desc "Zero-account post-quantum end-to-end encrypted messenger with multi-hop VPN shield"
  homepage "https://whisper.tsotchke.net/"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on arch: :arm64
  depends_on macos: ">= :ventura"

  app "Q-Veil Whisper.app"

  zap trash: [
    "~/Library/Application Support/Q-Veil Whisper",
    "~/Library/Caches/net.tsotchke.qveil.whisper",
  ]
end
