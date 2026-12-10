package testutil

import (
	"fmt"
	"reflect"
)

// PatchOf returns the patch P that sets each option of the settings s, a
// struct value, to its value in s: each field of s is copied into the field
// of P of the same name, which is a pointer to the field's type. The copy is
// shallow: a slice field of P shares its elements with s. It panics when s is
// not a struct, and on a field of s that P lacks or holds with another type.
func PatchOf[P any](s any) P {
	var p P
	src := reflect.ValueOf(s)
	if src.Kind() != reflect.Struct {
		panic(fmt.Sprintf("PatchOf takes a struct value, not %T", s))
	}
	dst := reflect.ValueOf(&p).Elem()
	for i := range src.NumField() {
		name := src.Type().Field(i).Name
		field := dst.FieldByName(name)
		if !field.IsValid() || field.Type() != reflect.PointerTo(src.Field(i).Type()) {
			panic(fmt.Sprintf("%T has no field %s of type *%s",
				p, name, src.Field(i).Type()))
		}
		v := reflect.New(src.Field(i).Type())
		v.Elem().Set(src.Field(i))
		field.Set(v)
	}
	return p
}
