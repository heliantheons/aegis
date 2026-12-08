package hermes

import (
	"context"

	hermesv1 "github.com/heliantheons/aegis/internal/rpc/hermes/v1"
)

func (c *Client) GetKeys(ctx context.Context, ownerType, ownerID string) ([][]byte, error) {
	resp, err := c.key.GetKeys(ctx, &hermesv1.GetKeysRequest{
		OwnerType: ownerType,
		OwnerId:   ownerID,
	})
	if err != nil {
		return nil, classifyLookupError(ctx, err, "keys not found")
	}
	return resp.Keys, nil
}

func (c *Client) GetIDPKey(ctx context.Context, appID, idpType string) (tAppID, tSecret string, err error) {
	resp, err := c.key.ResolveIDPKey(ctx, &hermesv1.ResolveIDPKeyRequest{
		AppId:   appID,
		IdpType: idpType,
	})
	if err != nil {
		return "", "", classifyLookupError(ctx, err, "idp key not found")
	}
	return resp.TAppId, resp.TSecret, nil
}
