# Fingerprint Tester

A small desktop app that walks you through testing the sensor and saves a
report. It uses `fprintd`, so it tests the driver you have installed.

## Running it

```bash
# Arch
sudo pacman -S python-gobject gtk4 libadwaita fprintd
# Debian 13
sudo apt install python3-gi gir1.2-gtk-4.0 gir1.2-adw-1 fprintd
# Fedora
sudo dnf install python3-gobject gtk4 libadwaita fprintd

./fingerprint_tester.py
```

It needs Python 3.11, PyGObject 3.50 and libadwaita 1.5 or newer. Ubuntu 24.04
is too old.

Start on the Setup page, which checks the sensor, the driver and the logging.
Scores and keypoints come from the `fprintd` log, so turn on detailed logging
there if it is off.

## Tests

- **Right finger** and **Wrong finger**: 5 touches is a quick check. Use 20 or 50 to judge how reliable matching is.
- **Held finger**: the sensor recovers after a finger is held down too long.
- **Enrol a spare finger**: never replaces a finger that is already enrolled.
- **Suspend and unlock**: suspends the laptop straight away, so save your work first.

Check the finger menu at the top of the window before you start. While a test
runs, nothing else can use the sensor, including login prompts.

## Results

Each session is saved in `~/fingerprint-tests/<date>/`. For a bug report, attach
`report.md`. It has your laptop model, versions, scores and keypoint counts, but no
fingerprint images. `fprintd.log` has more detail and includes your username, so
read it through before sharing it.

## Developing

`tests/run.sh` runs the app against a fake `fprintd` on a private bus and a
virtual display. It never touches the sensor or your stored fingerprints.
