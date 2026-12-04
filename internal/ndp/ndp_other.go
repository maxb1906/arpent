//go:build !windows

package ndp

import "errors"

func table() ([]Neighbor, error) {
	return nil, errors.New("table de voisins IPv6 : Windows uniquement")
}
