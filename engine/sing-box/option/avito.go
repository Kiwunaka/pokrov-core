package option

type AvitoOptions struct {
	DialerOptions
	ServerOptions
	Rooms      []string `json:"rooms"`
	SessionKey string   `json:"session_key"`
}
