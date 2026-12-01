// Package fingerprint identifie les appareils : fabricant d'après la MAC
// (base OUI de l'IEEE embarquée dans le socle commun des suites,
// socle/discovery), puis signatures et type d'appareil.
package fingerprint

import (
	"net"

	"github.com/maxb1906/socle/v2/discovery"
)

// Vendor renvoie le fabricant enregistré à l'IEEE pour le préfixe de mac,
// ou "" s'il est inconnu (ou si l'adresse est administrée localement).
func Vendor(mac net.HardwareAddr) string {
	if len(mac) < 3 || LocallyAdministered(mac) {
		return ""
	}
	return discovery.Vendor(mac.String())
}

// LocallyAdministered indique une MAC administrée localement (bit 1 du
// premier octet) : typiquement une adresse aléatoire de téléphone ou de
// machine virtuelle, qui ne désigne pas de fabricant.
func LocallyAdministered(mac net.HardwareAddr) bool {
	return len(mac) > 0 && mac[0]&0x02 != 0
}

// OUICount renvoie le nombre de préfixes de la base embarquée.
func OUICount() int { return discovery.OUICount() }
