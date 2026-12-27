D="$HOME/Library/Application Support/AlwaysUp"; mkdir -p "$D"
cat > "$D/triage.sh" <<'EOF'
#!/bin/bash
D="$HOME/Library/Application Support/AlwaysUp"
S=/Volumes/Lab/projects/local-llm/wazuh-triage.py
L="$D/triage.log"
log() { echo "$(date '+%F %T') $*" >> "$L"; }
m=$(cat "$D/mode" 2>/dev/null || echo off)
[ "$m" = qwen ] || { log "skipped: mode is $m"; exit 0; }
pgrep -x -U "$(id -u)" llama-server >/dev/null || { log "skipped: Qwen not running"; exit 0; }
[ -r "$S" ] || { log "skipped: Lab drive not readable"; exit 0; }
now=$(date +%s)
last=$(cat "$D/triage.last" 2>/dev/null || echo $((now - 3600)))
mins=$(( (now - last) / 60 + 2 )); [ "$mins" -gt 1440 ] && mins=1440
out=$(/usr/bin/python3 "$S" --minutes "$mins" 2>&1); rc=$?
log "rc=$rc minutes=$mins $(echo "$out" | grep -E '^(Note|Sending|No alerts|Saved:)|rror|failed|said' | tr '\n' ' ')"
if [ "$rc" -eq 0 ]; then
  echo "$now" > "$D/triage.last"
  f=$(echo "$out" | sed -n 's/^Saved: //p')
  [ -n "$f" ] && osascript -e "display notification \"New report: $(basename "$f")\" with title \"Qwen triage\""
else
  osascript -e 'display notification "Triage run failed. See triage.log in AlwaysUp." with title "Qwen triage"'
fi
exit 0
EOF
APP="$HOME/Applications/Qwen Triage.app"; mkdir -p "$APP/Contents/MacOS"
cat > "$APP/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Qwen Triage</string>
<key>CFBundleIdentifier</key><string>com.alwaysup.qwen-triage</string>
<key>CFBundleExecutable</key><string>qwen-triage</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>1.0</string>
<key>LSUIElement</key><true/>
<key>NSRemovableVolumesUsageDescription</key><string>The triage script and its reports are on the Lab drive.</string>
</dict></plist>
EOF
cat > /tmp/qwen-triage.c <<'EOF'
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
extern char **environ;
int main(void) {
  char path[1024]; const char *home = getenv("HOME"); int st; pid_t p;
  if (home == NULL) return 1;
  snprintf(path, sizeof path, "%s/Library/Application Support/AlwaysUp/triage.sh", home);
  char *args[] = {"/bin/bash", path, NULL};
  if (posix_spawn(&p, args[0], NULL, NULL, args, environ)) return 1;
  while (waitpid(p, &st, 0) < 0) ;
  return WIFEXITED(st) ? WEXITSTATUS(st) : 1;
}
EOF
clang -O2 -o "$APP/Contents/MacOS/qwen-triage" /tmp/qwen-triage.c && codesign --force --sign - "$APP" && codesign --verify "$APP" && echo "app built"
P="$HOME/Library/LaunchAgents/com.alwaysup.qwen-triage.plist"
cat > "$P" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>com.alwaysup.qwen-triage</string>
<key>ProgramArguments</key><array><string>$APP/Contents/MacOS/qwen-triage</string></array>
<key>StartCalendarInterval</key><dict><key>Minute</key><integer>7</integer></dict>
<key>RunAtLoad</key><false/>
</dict></plist>
EOF
launchctl bootout gui/$(id -u)/com.alwaysup.qwen-triage 2>/dev/null; sleep 1
launchctl bootstrap gui/$(id -u) "$P" && launchctl kickstart gui/$(id -u)/com.alwaysup.qwen-triage && echo "scheduled, first run started"
