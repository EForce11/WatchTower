package config

import (
	"fmt"
	"net/netip"
	"reflect"

	"gopkg.in/yaml.v3"
)

// decode stores n in v. Unlike the decoder of yaml, it names the key in every
// error. Unknown and repeated keys, empty list entries and aliases are errors.
// A key without a value counts as left out.
func decode(n *yaml.Node, v reflect.Value, key string) error {
	if key == "" {
		key = "the file"
	}
	isNull := n.Kind == yaml.ScalarNode && n.Tag == "!!null"
	switch {
	case n.Kind == yaml.AliasNode:
		return fmt.Errorf("%d: %s: aliases are not supported", n.Line, key)
	case isNull:
		return nil
	case v.Type() == reflect.TypeFor[netip.Prefix]():
		var s string
		if n.Kind == yaml.ScalarNode {
			s = n.Value
		}
		r, err := parseRange(s)
		if err != nil {
			return fmt.Errorf("%d: %s: %q is not an address or a range such as 172.18.0.0/16: %w", n.Line, key, n.Value, err)
		}
		v.Set(reflect.ValueOf(r))
		return nil
	case v.Kind() == reflect.Struct:
		return decodeStruct(n, v, key)
	case v.Kind() == reflect.Slice:
		return decodeList(n, v, key)
	}
	if err := n.Decode(v.Addr().Interface()); err != nil {
		return fmt.Errorf("%d: %s: want a value of type %s", n.Line, key, v.Kind())
	}
	return nil
}

func decodeStruct(n *yaml.Node, v reflect.Value, key string) error {
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("%d: %s: want keys with values", n.Line, key)
	}
	seen := make(map[string]bool)
	for i := 0; i+1 < len(n.Content); i += 2 {
		name, value := n.Content[i], n.Content[i+1]
		full := name.Value
		if key != "the file" {
			full = key + "." + full
		}
		field := -1
		for f := range v.NumField() {
			if name.Kind == yaml.ScalarNode && v.Type().Field(f).Tag.Get("yaml") == name.Value {
				field = f
			}
		}
		switch {
		case field < 0:
			return fmt.Errorf("%d: unknown key %q", name.Line, full)
		case seen[name.Value]:
			return fmt.Errorf("%d: %s is there twice", name.Line, full)
		}
		seen[name.Value] = true
		if err := decode(value, v.Field(field), full); err != nil {
			return err
		}
	}
	return nil
}

func decodeList(n *yaml.Node, v reflect.Value, key string) error {
	if n.Kind != yaml.SequenceNode {
		return fmt.Errorf("%d: %s: want a list", n.Line, key)
	}
	list := reflect.MakeSlice(v.Type(), len(n.Content), len(n.Content))
	for i, e := range n.Content {
		name := fmt.Sprintf("%s[%d]", key, i)
		if e.Kind == yaml.ScalarNode && e.Tag == "!!null" {
			return fmt.Errorf("%d: %s is empty", e.Line, name)
		}
		if err := decode(e, list.Index(i), name); err != nil {
			return err
		}
	}
	v.Set(list)
	return nil
}
