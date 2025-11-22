```markdown
# NetMonitor (Rust) - macOS Setup Guide

**NetMonitor** is a terminal-based network traffic analyzer for macOS. Inspired by `htop`, it provides a real-time table of active network connections, showing source/destination IPs, ports, and data usage.

Follow these steps sequentially to install the necessary tools, build the application, and run it.

---

## Phase 1: Install Prerequisites

Open your **Terminal** and run the following commands one by one to set up your environment.

### 1. Install Homebrew
(If you already have Homebrew, skip this step).
```bash
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
```
*Follow the instructions on screen to add Homebrew to your PATH if prompted.*

### 2. Install System Libraries
We need `libpcap` for packet capturing.
```bash
brew install libpcap
```

### 3. Install Rust
This installs the Rust compiler (`cargo`).
```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```
**Important:** After this command finishes, close your terminal window and open a new one, or run:
```bash
source "$HOME/.cargo/env"
```

---

## Phase 2: Create the Project

### 1. Initialize Project
Run this to create the folder structure:
```bash
cargo new net_monitor
cd net_monitor
```

### 2. Configure Dependencies (`Cargo.toml`)
Open the `Cargo.toml` file in your project folder. Replace its entire content with the following:

```toml
[package]
name = "net_monitor"
version = "0.1.0"
edition = "2021"

[dependencies]
pcap = "2.0.0"
etherparse = "0.13"
ratatui = "0.26"
crossterm = "0.27"
anyhow = "1.0"
```

---

## Phase 3: The Source Code (`src/main.rs`)

`src/main.rs` file.

*Note: This code is optimized for macOS. It prioritizes the `en0` (Wi-Fi) interface and enables "Immediate Mode" to ensure packets show up instantly.*

---

## Phase 4: Build and Run

### 1. Compile
Build the project in Release mode for speed.
```bash
cargo build --release
```

### 2. Run
Packet capturing requires root permissions. Run the binary with `sudo`.
```bash
sudo ./target/release/net_monitor
```

---

## Troubleshooting

**1. "Permission Denied" even with Sudo**
If you get an error immediately, macOS might be blocking your terminal from accessing the network.
*   Go to **System Settings > Privacy & Security > Local Network**.
*   Ensure your Terminal app (iTerm2, Terminal, Alacritty, etc.) is toggled **ON**.

**2. "Capturing on device: ap1" / Empty Table**
If the tool runs but shows no data, it might be listening on the wrong interface (e.g., AirDrop/Hotspot).
*   The code is set to look for `en0` (Wi-Fi) by default.
*   If you use Ethernet, edit `src/main.rs` and change `"en0"` to `"en1"` or `"eth0"`.
```
