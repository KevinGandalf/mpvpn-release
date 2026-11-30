package main

// obfsPin returns the certificate fingerprint of the running obfuscation
// relay (self-signed), for the client section in the admin UI.
var obfsPin = func() string { return "" }
