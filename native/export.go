package main

/*
#include <stdlib.h>
*/
import "C"

import "unsafe"

// GakidoRequest performs one HTTP request described by the JSON spec in `input`
// and returns a newly allocated C string holding the JSON ResponseSpec. The
// caller owns the returned pointer and must release it with GakidoFreeString.
//
//export GakidoRequest
func GakidoRequest(input *C.char) *C.char {
	return C.CString(handleRequest(C.GoString(input)))
}

// GakidoProfiles returns a newly allocated C string holding a JSON array of
// the tls-client profile names this library knows, so the Python side can
// check its profile mapping against the bundled tls-client version. The
// caller must release it with GakidoFreeString.
//
//export GakidoProfiles
func GakidoProfiles() *C.char {
	return C.CString(profileNamesJSON())
}

// GakidoCloseSession drops the clients cached for a session_id and closes their
// idle connections.
//
//export GakidoCloseSession
func GakidoCloseSession(id *C.char) {
	closeSession(C.GoString(id))
}

// GakidoStreamOpen sends the request described by the JSON spec and returns a
// JSON StreamSpec as soon as the response headers arrive. The caller releases
// the string with GakidoFreeString and the stream with GakidoStreamClose.
//
//export GakidoStreamOpen
func GakidoStreamOpen(input *C.char) *C.char {
	return C.CString(openStream(C.GoString(input)))
}

// GakidoStreamRead reads up to n decoded body bytes into buf. It returns the
// number of bytes read, 0 at the end of the body and -1 on error, in which case
// GakidoStreamError returns the reason.
//
//export GakidoStreamRead
func GakidoStreamRead(id C.longlong, buf *C.char, n C.int) C.int {
	if n <= 0 {
		return -1
	}
	return C.int(readStream(int64(id), unsafe.Slice((*byte)(unsafe.Pointer(buf)), int(n))))
}

// GakidoStreamError returns the last read error of a stream, or an empty
// string. The caller releases it with GakidoFreeString.
//
//export GakidoStreamError
func GakidoStreamError(id C.longlong) *C.char {
	return C.CString(streamError(int64(id)))
}

// GakidoStreamClose aborts a stream if it is still running and frees it.
//
//export GakidoStreamClose
func GakidoStreamClose(id C.longlong) {
	closeStream(int64(id))
}

// GakidoFreeString releases a string previously returned by any function here.
//
//export GakidoFreeString
func GakidoFreeString(p *C.char) {
	C.free(unsafe.Pointer(p))
}

// main is required for c-shared build mode but is never executed when the
// library is loaded from Python.
func main() {}
