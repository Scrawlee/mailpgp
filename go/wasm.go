package mailpgp

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/binary"
	"errors"
	"strings"
	"sync"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
)

//go:embed mailpgp.wasm
var binaryModule []byte

type compiled struct {
	runtime wazero.Runtime
	module  wazero.CompiledModule
}

// The module is compiled once, at the first call.
var load = sync.OnceValues(func() (*compiled, error) {
	ctx := context.Background()
	runtime := wazero.NewRuntime(ctx)
	if _, err := wasi_snapshot_preview1.Instantiate(ctx, runtime); err != nil {
		return nil, err
	}
	module, err := runtime.CompileModule(ctx, binaryModule)
	if err != nil {
		return nil, err
	}
	return &compiled{runtime, module}, nil
})

func instantiate() (api.Module, error) {
	c, err := load()
	if err != nil {
		return nil, err
	}
	// Without these, wazero gives a clock and random bytes that never change.
	config := wazero.NewModuleConfig().
		WithName("").
		WithStartFunctions("_initialize").
		WithRandSource(rand.Reader).
		WithSysWalltime().
		WithSysNanotime()
	return c.runtime.InstantiateModule(context.Background(), c.module, config)
}

// call runs an exported function on these parts.
func call(module api.Module, name string, parts ...[]byte) ([]byte, error) {
	var input []byte
	for _, part := range parts {
		input = binary.LittleEndian.AppendUint32(input, uint32(len(part)))
		input = append(input, part...)
	}
	// Not the context of the caller: stopping halfway would break the instance.
	ctx := context.Background()
	size := uint64(len(input))
	address, err := module.ExportedFunction("mailpgp_alloc").Call(ctx, size)
	if err != nil {
		return nil, err
	}
	if !module.Memory().Write(uint32(address[0]), input) {
		return nil, errors.New("message too large")
	}
	packed, err := module.ExportedFunction("mailpgp_"+name).Call(ctx, address[0], size)
	if err != nil {
		return nil, err
	}
	start, length := packed[0]>>32, packed[0]&0xffffffff
	view, ok := module.Memory().Read(uint32(start), uint32(length))
	if !ok || length == 0 {
		return nil, errors.New("answer out of memory")
	}
	output := append([]byte(nil), view...)
	if _, err := module.ExportedFunction("mailpgp_free").Call(ctx, start, length); err != nil {
		return nil, err
	}
	if output[0] != 0 {
		code, message, _ := strings.Cut(string(output[1:]), " ")
		return nil, &Error{Code: code, Message: message}
	}
	return output[1:], nil
}
