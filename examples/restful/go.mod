module github.com/synt0x-lab/gohardenx/examples/restful

go 1.26

require (
	github.com/synt0x-lab/gohardenx v0.0.0
	github.com/synt0x-lab/gohardenx/adapters/restfulroute v0.0.0-00010101000000-000000000000
)

require github.com/emicklei/go-restful/v3 v3.14.0

replace github.com/synt0x-lab/gohardenx => ../..

replace github.com/synt0x-lab/gohardenx/adapters/restfulroute => ../../adapters/restfulroute
