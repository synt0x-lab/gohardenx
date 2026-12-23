module github.com/synt0x-lab/gohardenx/examples/echo

go 1.26

require (
	github.com/labstack/echo/v5 v5.4.7
	github.com/synt0x-lab/gohardenx v0.0.0
	github.com/synt0x-lab/gohardenx/adapters/echoroute v0.0.0
)

require golang.org/x/time v0.15.0 // indirect

replace (
	github.com/synt0x-lab/gohardenx => ../..
	github.com/synt0x-lab/gohardenx/adapters/echoroute => ../../adapters/echoroute
)
