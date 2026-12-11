package guard

import (
	"reflect"
	"testing"
)

func TestParseAnsibleVaultReadsCloudflareToken(t *testing.T) {
	grafana := map[string]string{grafanaPrometheusKey: "glc_shared", grafanaLokiKey: "glc_shared"}
	withCloudflare := map[string]string{grafanaPrometheusKey: "glc_shared", grafanaLokiKey: "glc_shared", cloudflareVaultKey: "cf-Token_123"}
	for name, test := range map[string]struct {
		plain string
		want  map[string]string
	}{
		"yaml":                  {"common_alloy_grafana_token: glc_shared\nssl_certbot_cloudflare_api_token: cf-Token_123\nother: [1]\n", withCloudflare},
		"json":                  {`{"common_alloy_grafana_token":"glc_shared","ssl_certbot_cloudflare_api_token":"cf-Token_123"}`, withCloudflare},
		"assignments":           {"common_alloy_grafana_token=glc_shared\n# comment\nssl_certbot_cloudflare_api_token='cf-Token_123'\n", withCloudflare},
		"grafana only":          {"common_alloy_grafana_token: glc_shared\n", grafana},
		"empty cloudflare":      {"common_alloy_grafana_token: glc_shared\nssl_certbot_cloudflare_api_token: ''\n", grafana},
		"empty json cloudflare": {`{"common_alloy_grafana_token":"glc_shared","ssl_certbot_cloudflare_api_token":""}`, grafana},
	} {
		got, err := parseAnsibleVault([]byte(test.plain))
		if err != nil || !reflect.DeepEqual(got, test.want) {
			t.Fatalf("%s: %v, %v", name, got, err)
		}
	}
	for name, plain := range map[string]string{
		"invalid cloudflare": "common_alloy_grafana_token: glc_shared\nssl_certbot_cloudflare_api_token: 'bad token'\n",
		"cloudflare mapping": "common_alloy_grafana_token: glc_shared\nssl_certbot_cloudflare_api_token: {a: b}\n",
		"no grafana":         "ssl_certbot_cloudflare_api_token: cf-Token_123\n",
		"duplicate key":      "common_alloy_grafana_token=glc_shared\nssl_certbot_cloudflare_api_token=a\nssl_certbot_cloudflare_api_token=b\n",
	} {
		if got, err := parseAnsibleVault([]byte(plain)); err == nil {
			t.Fatalf("%s: accepted %v", name, got)
		}
	}
}
