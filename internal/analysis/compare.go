package analysis

import (
	"context"
	"packetatlas/internal/atlas"
	"packetatlas/internal/decode"
)

func Compare(ctx context.Context, paths, names [2]string) (atlas.Result, error) {
	bin, err := decode.Binary()
	if err != nil {
		return atlas.Result{}, err
	}
	var sides [2]atlas.Builder
	for i, path := range paths {
		if err := decode.Read(ctx, bin, path, sides[i].Observe); err != nil {
			return atlas.Result{}, err
		}
	}
	return atlas.Compare(names[0], names[1], sides[0].Exchanges, sides[1].Exchanges), nil
}
