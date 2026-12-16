package ray2sing

import (
	"encoding/json"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
)

func getTLSOptionsXray(decoded map[string]string) map[string]any {
	if !(decoded["tls"] == "tls" || decoded["security"] == "tls") {
		return nil
	}
	serverName := decoded["sni"]
	if serverName == "" {
		serverName = decoded["add"]
	}
	alpn := []string{"h2", "http/1.1"}
	if alpnlink, ok := decoded["alpn"]; ok && alpnlink != "" {
		alpn = strings.Split(alpnlink, ",")
	}

	fp := decoded["fp"]
	if fp == "" {
		// fp = "chrome"
	}
	allowInsecure := false
	if insecure, err := getOneOf(decoded, "insecure", "allowinsecure"); err == nil {
		allowInsecure = insecure == "true" || insecure == "1"
	}

	return map[string]any{
		"serverName":       serverName,
		"rejectUnknownSni": false,
		"allowInsecure":    allowInsecure,
		"alpn":             alpn,
		// "minVersion": "1.2",
		// "maxVersion": "1.3",
		// "disableSystemRoot": false,
		// "enableSessionResumption": true,
		"fingerprint": fp,
	}
}
func getRealityOptionsXray(decoded map[string]string) map[string]any {
	if !(decoded["security"] == "reality") {
		return nil
	}
	serverName := decoded["sni"]
	if serverName == "" {
		serverName = decoded["add"]
	}
	// alpn := []string{"h2", "http/1.1"}
	// if alpnlink, ok := decoded["alpn"]; ok && alpnlink != "" {
	// 	alpn = strings.Split(alpnlink, ",")
	// }

	fp := decoded["fp"]
	if fp == "" {
		// fp = "chrome"
	}

	return map[string]any{
		"serverName":  serverName,
		"fingerprint": fp,
		"shortId":     decoded["sid"],
		"spiderX":     decoded["spx"],
		"publicKey":   decoded["pbk"],
	}
}

func getMuxOptionsXray(decoded map[string]string) *map[string]any {
	if decoded["mux"] == "" {
		return nil
	}
	return &map[string]any{
		"enabled":     true,
		"concurrency": toInt(decoded["mux"]),
		// "xudpConcurrency": 16,
		// "xudpProxyUDP443": "reject"
	}
}
func getsplithttp(decoded map[string]string) map[string]any {
	path := decoded["path"]
	if path == "" {
		path = "/"
	}
	res := map[string]any{
		"path": path,
		"host": decoded["host"],

		// "headers": map[string]string{
		// 	"User-Agent": USER_AGENT,
		// }
	}
	if mode := decoded["mode"]; mode != "" {
		res["mode"] = decoded["mode"]
	}
	if extra, ok := decoded["extra"]; ok {

		var extraConfig map[string]any
		err := json.Unmarshal([]byte(extra), &extraConfig)
		if err != nil {
			return map[string]any{}
		}

		res["extra"] = extraConfig
	}

	return res

}
func gethttpupgrade(decoded map[string]string) map[string]any {
	path := decoded["path"]
	if path == "" {
		path = "/"
	}

	return map[string]any{
		"path": path,
		"host": decoded["host"],
		// "headers": map[string]string{
		// 	"User-Agent": USER_AGENT,
		// },
	}
}
func getwebsocket(decoded map[string]string) map[string]any {
	path := decoded["path"]
	if path == "" {
		path = "/"
	}

	return map[string]any{
		"path": path,
		"host": decoded["host"],
		// "headers": map[string]string{
		// 	"User-Agent": USER_AGENT,
		// },
	}
}

func geth2(decoded map[string]string) map[string]any {
	path := decoded["path"]
	if path == "" {
		path = "/"
	}

	return map[string]any{
		"path": path,
		"host": strings.Split(decoded["host"], ","),
		// "headers": map[string]string{
		// 	"User-Agent": USER_AGENT,
		// },
	}
}

func getquic(decoded map[string]string) map[string]any {

	return map[string]any{
		"security": decoded["quicSecurity"],
		"key":      decoded["key"],
		"header": map[string]string{
			"type": decoded["headertype"],
		},
	}
}

func getgrpc(decoded map[string]string) map[string]any {

	return map[string]any{
		"authority":   decoded["authority"],
		"serviceName": decoded["servicename"],
		"mode":        decoded["mode"],
		// "user_agent":  USER_AGENT,
	}
}

func getStreamSettingsXray(decoded map[string]string) (map[string]any, error) {

	net, path := decoded["net"], decoded["path"]
	if net == "" {
		net = decoded["type"]
	}
	if path == "" {
		path = decoded["servicename"]
	}
	// fmoption.Printf("\n\nheaderType:%s, net:%s, type:%s\n\n", decoded["headerType"], net, decoded["type"])
	// if (decoded["type"] == "http" || decoded["headertype"] == "http") && net == "tcp" {
	// 	net = "http"
	// }
	res := map[string]any{}
	if net == "splithttp" {
		net = "xhttp"
	}
	if net == "tcp" {
		net = "raw"
	}
	res["network"] = net
	switch net {
	case "raw":
		res[net+"Settings"] = map[string]any{}
		decoded["alpn"] = "http/1.1"
	case "httpupgrade":
		res[net+"Settings"] = gethttpupgrade(decoded)
		decoded["alpn"] = "http/1.1"
	case "ws":
		res[net+"Settings"] = getwebsocket(decoded)
		decoded["alpn"] = "http/1.1"
	case "grpc":
		res[net+"Settings"] = getgrpc(decoded)
		decoded["alpn"] = "h2"
	case "quic":
		res[net+"Settings"] = getquic(decoded)
		decoded["alpn"] = "h3"
	case "xhttp":
		res[net+"Settings"] = getsplithttp(decoded)
		if _, ok := decoded["alpn"]; !ok {
			decoded["alpn"] = "h2"
		}
	case "h2":
		res[net+"Settings"] = geth2(decoded)
		decoded["alpn"] = "h2"
	default:
		return nil, E.New("unknown transport type: " + net)
	}
	tls := getTLSOptionsXray(decoded)
	if tls != nil {
		res["security"] = "tls"
		res["tlsSettings"] = tls
	}
	reality := getRealityOptionsXray(decoded)
	if reality != nil {
		res["security"] = "reality"
		res["realitySettings"] = reality
	}
	return res, nil
}
