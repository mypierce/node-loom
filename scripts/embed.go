package scripts

import (
	_ "embed"
	"strings"
	"text/template"
)

//go:embed install-agent.sh.tmpl
var installer string

var InstallAgent = template.Must(template.New("install-agent.sh.tmpl").Funcs(template.FuncMap{
	"shellQuote": func(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'" },
}).Parse(installer))
