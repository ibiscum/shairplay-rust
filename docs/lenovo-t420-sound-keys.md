# Lenovo T420 sound hotkeys (mute / volume) troubleshooting

## Symptoms

- Fn volume keys do not change output volume
- Mute key does not mute audio
- Mute LED stays red permanently

## 1) Verify hotkey events are generated

Install `acpid` if needed:

- Debian/Ubuntu: `sudo -A apt update && sudo -A apt install acpid`
- Fedora/RHEL: `sudo -A dnf install acpid`
- Arch: `sudo -A pacman -S acpid`

Then run:

```bash
acpi_listen
```

Press mute / volume keys and confirm events like:

- `button/volumeup VOLUP ...`
- `button/volumedown VOLDN ...`
- `button/mute MUTE ...`

If these appear, kernel hotkeys are working and userspace mapping is the issue.

## 2) Map ACPI events to real volume actions

Create handler (verified working on Lenovo T420):

```bash
sudo -A tee /etc/acpi/thinkpad-volume.sh >/dev/null <<'EOF'
#!/bin/sh
event="$1"

case "$event" in
  button/volumeup)   amixer -q sset Master 5%+ unmute ;;
  button/volumedown) amixer -q sset Master 5%- unmute ;;
  button/mute)       amixer -q sset Master toggle ;;
esac
EOF

sudo -A chmod +x /etc/acpi/thinkpad-volume.sh
```

Create ACPI rules:

```bash
sudo -A tee /etc/acpi/events/thinkpad-volumeup >/dev/null <<'EOF'
event=button/volumeup.*
action=/etc/acpi/thinkpad-volume.sh button/volumeup
EOF

sudo -A tee /etc/acpi/events/thinkpad-volumedown >/dev/null <<'EOF'
event=button/volumedown.*
action=/etc/acpi/thinkpad-volume.sh button/volumedown
EOF

sudo -A tee /etc/acpi/events/thinkpad-mute >/dev/null <<'EOF'
event=button/mute.*
action=/etc/acpi/thinkpad-volume.sh button/mute
EOF
```

Reload:

```bash
sudo -A systemctl restart acpid
```

## 3) Optional checks

- `amixer scontrols` (inspect available ALSA controls)
- `wpctl get-volume @DEFAULT_AUDIO_SINK@` (PipeWire current level/mute)

If mute toggles in software but LED behavior is wrong, this is usually LED state sync and not hotkey detection.
