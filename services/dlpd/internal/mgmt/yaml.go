package mgmt

import "gopkg.in/yaml.v3"

func yamlDecode(data []byte, v any) error {
	return yaml.Unmarshal(data, v)
}
