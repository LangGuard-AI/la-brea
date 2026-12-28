package core

import "net/http"

// IIS 10 picks a request's handler by its verb as well as its path. Its default mappings send
// OPTIONS and TRACE on any path to the protocol support module, and GET, HEAD, POST and DEBUG on an
// .aspx page to ASP.NET; any other verb falls to the static file handler, which serves GET and HEAD
// only and answers the rest with a 405. The site's pages and static files follow these mappings;
// plug-in modules keep their own method handling, as route asks them first.
// shortcut: written from IIS 10's default handler mappings and public scan output, not recorded; TRACE and DEBUG get the 405 (IMPROVEMENTS).

const (
	iisStaticAllow = "GET, HEAD, OPTIONS, TRACE"       // the static file handler's Allow on its 405
	iisOptions     = "OPTIONS, TRACE, GET, HEAD, POST" // the protocol support module's Allow and Public
)

// iis405 is IIS's 405 page for a remote client.
var iis405 = iisErrorPage("405 - HTTP verb used to access this page is not allowed.",
	"The page you are looking for cannot be displayed because an invalid method (HTTP verb) was used to attempt access.")

// verbReply is IIS's own reply to r's verb on one of the site's pages (page) or static files; nil
// when the page or file answers it: GET and HEAD, and POST to a page ASP.NET runs. No handler reads
// a body sent with the verb, so handle reads it for telemetry.
func (s *Server) verbReply(r *http.Request, page bool) *Response {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		return nil
	case http.MethodPost:
		if page {
			return nil
		}
	case http.MethodOptions:
		h := s.iisNative(http.Header{"Allow": {iisOptions}, "Public": {iisOptions}})
		return &Response{Status: http.StatusOK, Header: h, own: true, unmatched: true}
	}
	h := s.iisNative(html())
	h.Set("Allow", iisStaticAllow)
	return &Response{Status: http.StatusMethodNotAllowed, Header: h, Body: iis405, own: true, unmatched: true}
}

// iisErrorPage is one of IIS 10's own error pages for remote clients (its en-US custerr files), as
// the site's 404 page (personas/brindlewood/pages/404.html) has it: CRLF lines, the status as title
// and heading, and one line of text. The page is the same on every IIS 10 site, so it is not a
// persona file.
func iisErrorPage(status, text string) []byte {
	return []byte("<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\">\r\n" +
		"<html xmlns=\"http://www.w3.org/1999/xhtml\">\r\n" +
		"<head>\r\n" +
		"<meta http-equiv=\"Content-Type\" content=\"text/html; charset=iso-8859-1\"/>\r\n" +
		"<title>" + status + "</title>\r\n" +
		"<style type=\"text/css\">\r\n" +
		"<!--\r\n" +
		"body{margin:0;font-size:.7em;font-family:Verdana, Arial, Helvetica, sans-serif;background:#EEEEEE;}\r\n" +
		"fieldset{padding:0 15px 10px 15px;} \r\n" +
		"h1{font-size:2.4em;margin:0;color:#FFF;}\r\n" +
		"h2{font-size:1.7em;margin:0;color:#CC0000;} \r\n" +
		"h3{font-size:1.2em;margin:10px 0 0 0;color:#000000;} \r\n" +
		"#header{width:96%;margin:0 0 0 0;padding:6px 2% 6px 2%;font-family:\"trebuchet MS\", Verdana, sans-serif;color:#FFF;\r\n" +
		"background-color:#555555;}\r\n" +
		"#content{margin:0 0 0 2%;position:relative;}\r\n" +
		".content-container{background:#FFF;width:96%;margin-top:8px;padding:10px;position:relative;}\r\n" +
		"-->\r\n" +
		"</style>\r\n" +
		"</head>\r\n" +
		"<body>\r\n" +
		"<div id=\"header\"><h1>Server Error</h1></div>\r\n" +
		"<div id=\"content\">\r\n" +
		" <div class=\"content-container\"><fieldset>\r\n" +
		"  <h2>" + status + "</h2>\r\n" +
		"  <h3>" + text + "</h3>\r\n" +
		" </fieldset></div>\r\n" +
		"</div>\r\n" +
		"</body>\r\n" +
		"</html>\r\n")
}
