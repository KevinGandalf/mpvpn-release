//go:build !linux

package main

func noEcho(int) func() { return func() {} }
