module github.com/synt0x-lab/gohardenx/examples/chi

go 1.26

require (
	github.com/go-chi/chi/v5 v5.5.0
	github.com/synt0x-lab/gohardenx v0.0.0
	github.com/synt0x-lab/gohardenx/adapters/chiroute v0.0.0
)

replace (
	github.com/synt0x-lab/gohardenx => ../..
	github.com/synt0x-lab/gohardenx/adapters/chiroute => ../../adapters/chiroute
)
