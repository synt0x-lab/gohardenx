module github.com/synt0x-lab/gohardenx/examples/huma

go 1.26.10

require (
	github.com/danielgtaylor/huma/v2 v2.41.0
	github.com/go-chi/chi/v5 v5.5.0
	github.com/synt0x-lab/gohardenx v0.0.0
	github.com/synt0x-lab/gohardenx/adapters/chiroute v0.0.0-00010101000000-000000000000
)

replace github.com/synt0x-lab/gohardenx => ../..

replace github.com/synt0x-lab/gohardenx/adapters/chiroute => ../../adapters/chiroute
