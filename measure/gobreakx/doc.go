// Package gobreakx measures gohardenx on the two released images of gobreakx, a web
// application that is insecure on purpose, and its secure twin.
//
//	go test -tags measure -count=1 -v ./measure/gobreakx
//
// That starts containers, bound to 127.0.0.1 only, and removes them afterwards. It needs
// Docker and nothing else. Without the tag, no container is started.
//
// What to expect is in expected.json. It was written before the first run and is never
// adapted to a result. What came out is in the results directory. The authors of
// gohardenx also wrote gobreakx, so this shows whether something got worse. It is not
// independent evidence.
package gobreakx
