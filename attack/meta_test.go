package attack

import (
	"net/http"
	"slices"
	"strings"
	"testing"
)

const (
	metaPolicy   = `<meta http-equiv="Content-Security-Policy" content="default-src 'self'">`
	metaReferrer = `<meta name="referrer" content="no-referrer">`
)

func TestMetaElements(t *testing.T) {
	both := metaPolicy + metaReferrer
	for name, tt := range map[string]struct {
		page             string
		scripts, address bool
	}{
		"in the head":     {"<!DOCTYPE html>\n<html lang=en><head>\n<meta charset=utf-8><title>a < b</title>" + both + "</head><body>x", true, true},
		"without a head":  {both + "<p>x", true, true},
		"after a mark":    {"\ufeff<!doctype html>" + both, true, true},
		"other spelling":  {"<META HTTP-EQUIV=content-security-policy CONTENT=\"SCRIPT-SRC 'none'\"/><Meta Content='Same-Origin' Name=Referrer>", true, true},
		"entities":        {`<meta http-equiv="Content-Security-Policy" content="default-src &#39;self&#39;"><meta name=referrer content="no&#45;referrer">`, true, true},
		"after a comment": {"<!-- a > b -->" + both, true, true},
		"after a style":   {"<style>p > a { }</style><link rel=icon href=/i>" + both, true, true},
		"after a script":  {"<script>a()</script>" + both, false, true},

		"nothing":                    {"<p>x", false, false},
		"in a comment":               {"<!-- " + both + " -->", false, false},
		"in an open comment":         {"<!-- " + both, false, false},
		"in a script":                {"<script>'" + both + "'</script>", false, false},
		"in an open script":          {"<script>" + both, false, false},
		"in a script twice":          {"<script><!--<script></script>" + both + "--></script>", false, false},
		"in a style":                 {"<style>" + both + "</style>", false, false},
		"in a template":              {"<template>" + both + "</template>", false, false},
		"in a textarea":              {"<textarea>" + both + "</textarea>", false, false},
		"in a title":                 {"<title>" + both + "</title>", false, false},
		"in a title, no end":         {"<title></titles>" + both, false, false},
		"in noscript":                {"<noscript>" + both + "</noscript>", false, false},
		"in an attribute":            {`<link title='` + metaReferrer + `'>`, false, false},
		"in the end tag":             {`<title></title a='>` + both + `'>`, false, false},
		"after the head":             {"<head></head>" + both, false, false},
		"in the body":                {"<body>" + both, false, false},
		"after text":                 {"hello" + both, false, false},
		"after an element":           {"<p>" + both, false, false},
		"after a short comment":      {"<!--><body>-->" + both, false, false},
		"after a comment of a dash":  {"<!---><body>-->" + both, false, false},
		"after a title like its end": {"<title></titles></title>" + both, true, true},
		"after an odd comment":       {"<!-- --!><body>-->" + both, false, false},
		"not closed":                 {`<meta name="referrer" content="no-referrer"`, false, false},
		"no quote at the end":        {`<meta name="referrer" content="no-referrer>`, false, false},

		"other directive":         {`<meta http-equiv="Content-Security-Policy" content="img-src 'self'"><meta name=referrer content=unsafe-url>`, false, false},
		"no value":                {`<meta http-equiv="Content-Security-Policy" content=""><meta name=referrer content="">`, false, false},
		"no content":              {`<meta http-equiv="Content-Security-Policy"><meta name=referrer>`, false, false},
		"unknown value":           {`<meta name=referrer content="none"><meta http-equiv="Content-Security-Policy" content="yes">`, false, false},
		"list":                    {`<meta name=referrer content="no-referrer, origin">`, false, false},
		"report only":             {`<meta http-equiv="Content-Security-Policy-Report-Only" content="default-src 'self'">`, false, false},
		"as a name":               {`<meta name="Content-Security-Policy" content="default-src 'self'"><meta http-equiv=referrer content=no-referrer>`, false, false},
		"first of two":            {`<meta name=x name=referrer content=no-referrer>`, false, false},
		"last one counts":         {metaReferrer + `<meta name=referrer content=always>`, false, false},
		"unknown is none":         {metaReferrer + `<meta name=referrer content=nonsense>`, false, true},
		"unsafe in the body":      {metaReferrer + `<p><META name=referrer content=unsafe-url>`, false, false},
		"unsafe after an end tag": {metaReferrer + `</p><meta name=referrer content=always>`, false, false},
		"harmless in the body":    {metaReferrer + `<p>always unsafe-url <meta charset=utf-8>`, false, true},
		"old word":                {`<meta name=referrer content=never>`, false, true},
		"long s":                  {`<meta http-equiv="Content-ſecurity-Policy" content="default-src 'self'">`, false, false},
	} {
		p := pagePolicies(http.Header{}, tt.page)
		if slices.ContainsFunc(p.inHead, limitsScripts) != tt.scripts || p.hidesAddresses() != tt.address {
			t.Errorf("%s: got %q and %q", name, p.inHead, p.referrer)
		}
	}
}

// What the header says about addresses, and which of the two counts.
func TestReferrerPolicyOfHeaderAndPage(t *testing.T) {
	for _, tt := range []struct {
		header, page string
		want         bool
	}{
		{"no-referrer", "", true}, {"Same-Origin", "", true}, {"", "", false}, {"nonsense", "", false}, {"unsafe-url", "", false}, {"never", "", false},
		{"no-referrer, unsafe-url", "", false}, {"unsafe-url, no-referrer", "", true}, {"no-referrer, nonsense", "", true},
		{"unsafe-url", metaReferrer, true}, {"no-referrer", "<meta name=referrer content=unsafe-url>", false},
	} {
		h := http.Header{"Referrer-Policy": {tt.header}}
		if got := pagePolicies(h, tt.page).hidesAddresses(); got != tt.want {
			t.Errorf("%q and %q: %v", tt.header, tt.page, got)
		}
	}
}

// The whole test accepts the two elements, but not against frames.
func TestMetaElementsInTheReport(t *testing.T) {
	spec := func(page, kind string) Spec {
		s := answering(func(_ string, h http.Header) {
			h.Del("Referrer-Policy")
			h.Set("Content-Security-Policy", "frame-ancestors 'none'")
		}, true)
		do := s.Target.do
		s.Target.do = func(r *http.Request) exchange {
			out := do(r)
			if r.URL.Path == "/page" {
				out.body = page
				out.header.Set("Content-Type", kind)
			}
			return out
		}
		return s
	}
	wantGreen(t, spec("<title>x</title>"+metaPolicy+metaReferrer, "text/html; charset=utf-8"))
	for _, s := range []Spec{spec("<p>"+metaPolicy+metaReferrer, "text/html"), spec(metaPolicy+metaReferrer, "application/xhtml+xml")} {
		r := check(s)
		if r.count(broken) != 2 || !strings.Contains(r.String(), scriptPolicy) || !strings.Contains(r.String(), referrerPolicy) {
			t.Errorf("want two findings, got:\n%s", r)
		}
	}
	s := answering(func(_ string, h http.Header) { h.Set("Content-Security-Policy", "default-src 'self'") }, true)
	do := s.Target.do
	s.Target.do = func(r *http.Request) exchange {
		out := do(r)
		if r.URL.Path == "/page" {
			out.body = `<meta http-equiv="Content-Security-Policy" content="frame-ancestors 'none'"><meta http-equiv="X-Frame-Options" content="DENY">`
		}
		return out
	}
	if r := check(s); r.count(broken) != 1 || !strings.Contains(r.String(), framing) {
		t.Errorf("want one finding, got:\n%s", r)
	}

	// Scripts are limited by the element alone, and that does not help against frames.
	s = spec(`<meta http-equiv="Content-Security-Policy" content="default-src 'self'; frame-ancestors 'none'">`+metaReferrer, "text/html")
	do = s.Target.do
	s.Target.do = func(r *http.Request) exchange {
		out := do(r)
		out.header.Del("Content-Security-Policy")
		return out
	}
	if r := check(s); r.count(broken) != 1 || !strings.Contains(r.String(), framing) || strings.Contains(r.String(), scriptPolicy) {
		t.Errorf("want only the frames, got:\n%s", r)
	}
}

func FuzzPagePolicies(f *testing.F) {
	for _, s := range []string{metaPolicy, "<!doctype html><title>x</title>" + metaReferrer, "<script><!--</script>", "<a b='", "<İ\xff></script"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, page string) {
		p := pagePolicies(http.Header{}, page)
		if (len(p.inHead) > 0 || p.referrer != "") && !strings.Contains(lower(page), "<meta") {
			t.Errorf("found something in %q", page)
		}
		if p := pagePolicies(http.Header{}, "<!--"+strings.ReplaceAll(page, "-->", "")); len(p.inHead) > 0 || p.referrer != "" {
			t.Errorf("read a comment: %q", page)
		}
	})
}
