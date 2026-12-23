module github.com/synt0x-lab/gohardenx/examples/mux

go 1.26

require (
	github.com/synt0x-lab/gohardenx v0.0.0
	github.com/synt0x-lab/gohardenx/adapters/muxroute v0.0.0-00010101000000-000000000000
)

require github.com/gorilla/mux v1.8.1

replace github.com/synt0x-lab/gohardenx => ../..

replace github.com/synt0x-lab/gohardenx/adapters/muxroute => ../../adapters/muxroute
