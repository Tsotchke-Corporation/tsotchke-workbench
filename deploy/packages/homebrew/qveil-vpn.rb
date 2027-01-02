cask "qveil-vpn" do
  version "1.6.9"
  sha256 "f6aa21d3d2e4af314033c3e006f391da503a5746ca6c6dc01a1ff824688b1bd5"

  url "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/download/v#{version}/Q-Veil-v#{version}-macos-arm64.app.zip",
      verified: "github.com/Tsotchke-Corporation/tsotchke-workbench/"
  name "Q-Veil VPN"
  desc "Post-quantum multi-hop VPN and Whisper client with RFC 9474 blind passes"
  homepage "https://vpn.tsotchke.net/"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on arch: :arm64
  depends_on macos: ">= :ventura"

  app "Q-Veil.app"

  zap trash: [
    "~/Library/Application Support/Q-Veil",
    "~/Library/Caches/net.tsotchke.qveil",
    "~/Library/Preferences/net.tsotchke.qveil.plist",
  ]
end
