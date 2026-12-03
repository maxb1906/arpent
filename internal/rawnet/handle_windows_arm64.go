//go:build windows && arm64

package rawnet

// Windows ARM64 : gopacket/pcap (v1.1.19) ne fournit pas ses définitions
// pour cette architecture. Le mode avancé (ARP brut, Npcap) est
// indisponible ; le reste d'Arpent (balayage TCP/ICMP, services, rapports)
// fonctionne.
func check() Status { return Status{Reason: "advanced.reason.arm64"} }

func open(Iface) (Handle, error) { return nil, ErrNotSupported }
