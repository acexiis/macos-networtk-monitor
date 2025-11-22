use anyhow::Result;
use crossterm::{
    event::{self, Event, KeyCode},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use etherparse::{InternetSlice, SlicedPacket, TransportSlice};
use pcap::Device;
use ratatui::{
    prelude::*,
    widgets::{Block, Borders, Row, Table},
};
use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

// --- Data Structures ---

// Represents a unique connection flow
#[derive(Debug, Clone, Hash, Eq, PartialEq)]
struct ConnectionKey {
    src_ip: String,
    dst_ip: String,
    src_port: u16,
    dst_port: u16,
    protocol: String,
}

// Holds the stats for a connection
#[derive(Debug, Clone)]
struct ConnectionStats {
    bytes: u64,
    last_seen: Instant,
}

type TrafficMap = Arc<Mutex<HashMap<ConnectionKey, ConnectionStats>>>;

// --- Packet Capture Logic ---

fn start_capture(shared_data: TrafficMap) {
    thread::spawn(move || {
        // 1. Find the device named "en0" explicitly (common on macOS)
        // If "en0" is not found, it falls back to the default lookup.
        let devices = Device::list().expect("Error listing devices");
        let device = devices
            .into_iter()
            .find(|d| d.name == "en0")
            .unwrap_or_else(|| Device::lookup().unwrap().unwrap());

        // 2. Open the device for capturing
        let mut cap = pcap::Capture::from_device(device)
            .unwrap()
            .promisc(true)        // Capture traffic not addressed to this machine
            .snaplen(5000)        // Max length of packet to capture
            .timeout(250)         // Timeout
            .immediate_mode(true) // CRITICAL for macOS: Delivers packets immediately
            .open()
            .unwrap();

        loop {
            // 3. Read packet
            if let Ok(packet) = cap.next_packet() {
                // 4. Parse packet using etherparse
                if let Ok(parsed) = SlicedPacket::from_ethernet(&packet.data) {
                    let len = packet.header.len as u64;
                    
                    let mut src_ip = String::new();
                    let mut dst_ip = String::new();
                    let mut src_port = 0;
                    let mut dst_port = 0;
                    let mut proto = "Unknown".to_string();

                    // Extract IP details
                    if let Some(ip) = parsed.ip {
                        match ip {
                            InternetSlice::Ipv4(ipv4, _) => {
                                src_ip = ipv4.source_addr().to_string();
                                dst_ip = ipv4.destination_addr().to_string();
                            }
                            // FIX: Removed extra underscore to match etherparse 0.13 signature
                            InternetSlice::Ipv6(ipv6, _) => {
                                src_ip = ipv6.source_addr().to_string();
                                dst_ip = ipv6.destination_addr().to_string();
                            }
                        }
                    }

                    // Extract Transport (Port) details
                    if let Some(transport) = parsed.transport {
                        match transport {
                            TransportSlice::Tcp(tcp) => {
                                src_port = tcp.source_port();
                                dst_port = tcp.destination_port();
                                proto = "TCP".to_string();
                            }
                            TransportSlice::Udp(udp) => {
                                src_port = udp.source_port();
                                dst_port = udp.destination_port();
                                proto = "UDP".to_string();
                            }
                            _ => {}
                        }
                    }

                    // Only update if we found valid IP/Port info
                    if !src_ip.is_empty() && src_port != 0 {
                        let key = ConnectionKey {
                            src_ip,
                            dst_ip,
                            src_port,
                            dst_port,
                            protocol: proto,
                        };

                        // Lock the mutex and update data
                        let mut map = shared_data.lock().unwrap();
                        let entry = map.entry(key).or_insert(ConnectionStats {
                            bytes: 0,
                            last_seen: Instant::now(),
                        });
                        entry.bytes += len;
                        entry.last_seen = Instant::now();
                    }
                }
            }
        }
    });
}

// --- UI Logic ---

fn main() -> Result<()> {
    // Setup Shared State
    let traffic_data: TrafficMap = Arc::new(Mutex::new(HashMap::new()));
    
    // Start the packet sniffer in the background
    start_capture(traffic_data.clone());

    // Setup Terminal (TUI)
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    // Main UI Loop
    loop {
        terminal.draw(|f| {
            let size = f.size();
            
            // Get data from shared state
            let data = traffic_data.lock().unwrap();
            
            // Sort data by bytes (descending) and convert to rows
            let mut sorted_data: Vec<(&ConnectionKey, &ConnectionStats)> = data.iter().collect();
            sorted_data.sort_by(|a, b| b.1.bytes.cmp(&a.1.bytes));

            // Create Table Rows
            let rows: Vec<Row> = sorted_data.iter().take(50).map(|(key, stats)| {
                Row::new(vec![
                    key.protocol.clone(),
                    format!("{}:{}", key.src_ip, key.src_port),
                    format!("{}:{}", key.dst_ip, key.dst_port),
                    format!("{:.2} KB", stats.bytes as f64 / 1024.0),
                ])
            }).collect();

            // Define Table Style
            let table = Table::new(
                rows,
                [
                    Constraint::Percentage(10),
                    Constraint::Percentage(35),
                    Constraint::Percentage(35),
                    Constraint::Percentage(20),
                ]
            )
            .header(Row::new(vec!["PROTO", "SOURCE", "DESTINATION", "DATA VOLUME"])
                .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)))
            .block(Block::default().title(" Network Monitor (Htop Style) ").borders(Borders::ALL));

            f.render_widget(table, size);
        })?;

        // Input Handling (Press 'q' to quit)
        if event::poll(Duration::from_millis(100))? {
            if let Event::Key(key) = event::read()? {
                if key.code == KeyCode::Char('q') {
                    break;
                }
            }
        }
    }

    // Restore Terminal on exit
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    Ok(())
}
