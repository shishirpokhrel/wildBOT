# OUTPUTS SCAN DATA TO ~/.wildbot/scans

docker run --rm -it -v "$HOME/.wildbot/scans:/root/.wildbot/scans" -v "$HOME/.config/wildbot:/root/.config/wildbot" --platform "linux/amd64" blacklanternsecurity/wildbot:stable "$@"
