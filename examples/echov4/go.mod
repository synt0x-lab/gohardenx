module github.com/synt0x-lab/gohardenx/examples/echov4

go 1.26.0

require (
	github.com/labstack/echo/v4 v4.16.6
	github.com/synt0x-lab/gohardenx v0.0.0
	github.com/synt0x-lab/gohardenx/adapters/echov4route v0.0.0-00010101000000-000000000000
)

require (
	github.com/labstack/gommon v0.5.0 // indirect
	github.com/mattn/go-colorable v0.1.15 // indirect
	github.com/mattn/go-isatty v0.0.22 // indirect
	github.com/valyala/bytebufferpool v1.0.0 // indirect
	github.com/valyala/fasttemplate v1.2.2 // indirect
	golang.org/x/crypto v0.60.0 // indirect
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	golang.org/x/time v0.15.0 // indirect
)

replace github.com/synt0x-lab/gohardenx => ../..

replace github.com/synt0x-lab/gohardenx/adapters/echov4route => ../../adapters/echov4route
