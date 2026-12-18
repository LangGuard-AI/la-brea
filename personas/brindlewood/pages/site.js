{%- /* The site's own script, served from script_path; empty (so not on the site) when there is none.
     Written in this developer's style: jQuery in one of three habits when the master loads jQuery
     and the developer uses it, else plain DOM code (var, const/let or window.onload). It does what
     this site needs (menu, cookie notice, footer year, the Track and upload checks) and every ID it
     looks for is one this deployment's pages have. */ -%}
{%- if ne (c "script_path") "none" -%}
{%- $jq := and (ne (c "jquery") "none") (eq (c "js_uses_jq") "yes") -%}
{%- $st := c "js_style" -%}{%- if $jq%}{%$st = c "jq_style"%}{%end -%}
{%- $cm := c "js_comments" -%}
{%- $toggle := and (eq (c "nav_toggle") "yes") (ne (c "site_master") "xhtml") -%}
{%- $cookie := eq (c "cookie_banner") "yes" -%}{%- $year := eq (c "js_year") "yes" -%}
{%- $upl := eq (pick "js_upload" "yes" "no" "yes" "no") "yes" -%}
{%- $trk := or (eq (c "js_track") "yes") (not (or $toggle $cookie $year $upl)) -%}
{%- $open := pick "open_cls" "open" "is-open" "show" "expanded" -%}
{%- $err := pick "msg_cls" "error" "error-message" "msg-error" "validation" -%}
{%- $cc := print (pick "consent_cookie" "cookie_consent" "cookies_accepted" "bwp_cookies" "CookieConsent") "=" -%}
{%- $age := pick "cookie_age" "31536000" "15552000" "2592000" -%}
{%- $mb := c "upload_mb" -%}
{%- $rp := c "ref_prefix" -%}{%- $rn := c "ref_digits" -%}{%- $rw := "eight" -%}{%- if eq $rn "9"%}{%$rw = "nine"%}{%else if eq $rn "10"%}{%$rw = "ten"%}{%end -%}
{%- /* the digits of the site's one example reference (ref_example in layouts/facts.html) */ -%}
{%- $ex := rnd "ref_example" "digit" 8 -%}{%- if eq $rn "9"%}{%$ex = rnd "ref_example" "digit" 9%}{%else if eq $rn "10"%}{%$ex = rnd "ref_example" "digit" 10%}{%end -%}
{%- $badref := pick "js_badref" (print "Please enter a reference like " $rp $ex ".") (print "That does not look like a payment reference. It should be " $rp " followed by " $rn " digits.") (print "Check your reference: " $rp " and " $rw " digits, no spaces.") (print "Payment references start with " $rp " and have " $rn " numbers after it.") -%}
{%- $mnone := pick "js_mnone" "Please choose a document to upload." "Please select a file first." "No file selected." -%}
{%- $mtype := pick "js_mtype" "Please upload a PDF, JPG or PNG file." "Only PDF, JPG and PNG files are accepted." "That type of file is not accepted. Use PDF, JPG or PNG." -%}
{%- $msize := pick "js_msize" "That file is too large. The maximum size is" "Files must be smaller than" "Sorry, that file is over the limit of" -%}
{%- $rc := num "js_refcheck" 1 3 -%}{%- $any := false -%}
{%- $h := num "js_head" 0 3 -%}
{%- if eq $h 1%}/* {%c "script_path"%} */

{%else if eq $h 2%}// Brindlewood Pay - site scripts

{%else if eq $h 3%}/*
 * Brindlewood Pay
 * {%pick "js_by" "Site scripts" "Front-end behaviour" "Common page script" "Public website"%}{%if and $jq (eq (num "js_req" 0 1) 1)%} - requires jQuery{%end%}
 */

{%end -%}
{%- if eq $st "ready" -%}
$(function () {
{%- if $toggle%}{%if $any%}
{%end%}{%$any = true%}
{%if eq $cm "short"%}    // mobile menu
{%else if eq $cm "long"%}    // Show or hide the main menu on small screens.
{%end%}    $('#{%template "id_toggle"%}').on('click', function () {
        var open = $('#{%template "id_nav"%}').toggleClass('{%$open%}').hasClass('{%$open%}');
        $(this).attr('aria-expanded', open);
    });
{%- end%}
{%- if $cookie%}{%if $any%}
{%end%}{%$any = true%}
{%if eq $cm "short"%}    // cookie notice
{%else if eq $cm "long"%}    // The cookie notice stays until the visitor accepts it.
{%end%}    if (document.cookie.indexOf('{%$cc%}') === -1) {
        $('#{%template "id_cookie"%}').show();
    }
    $('#{%template "id_cookie_btn"%}').on('click', function () {
        document.cookie = '{%$cc%}1; max-age={%$age%}; path=/';
        $('#{%template "id_cookie"%}').hide();
    });
{%- end%}
{%- if $trk%}{%if $any%}
{%end%}{%$any = true%}
{%if eq $cm "short"%}    // payment reference check
{%else if eq $cm "long"%}    // Track page: references are {%template "ref_pfx"%} followed by {%template "ref_n"%} digits.
{%end%}    $('#{%template "id_track_input"%}').closest('form').on('submit', function (e) {
        var ref = $.trim($('#{%template "id_track_input"%}').val()).toUpperCase();
        if ({%if eq $rc 1%}!/^{%template "ref_pfx"%}\d{{%template "ref_n"%}}$/.test(ref){%else if eq $rc 2%}!/^{%template "ref_pfx"%}[0-9]{{%template "ref_n"%}}$/i.test(ref){%else%}ref.length !== {%template "ref_len"%} || ref.indexOf('{%template "ref_pfx"%}') !== 0{%end%}) {
            e.preventDefault();
            $('#{%template "id_track_hint"%}').addClass('{%$err%}').text('{%$badref%}');
            return;
        }
        $('#{%template "id_track_input"%}').val(ref);
    });
{%- end%}
{%- if $upl%}{%if $any%}
{%end%}{%$any = true%}
{%if eq $cm "short"%}    // upload check
{%else if eq $cm "long"%}    // KYC documents: PDF, JPG or PNG, {%$mb%}MB at most (web.config allows no more).
{%end%}    $('#{%template "id_upl_file"%}').closest('form').on('submit', function (e) {
        var input = $('#{%template "id_upl_file"%}')[0], msg = '';
        if (!input.files || input.files.length === 0) {
            msg = '{%$mnone%}';
        } else if (!/\.(pdf|jpe?g|png)$/i.test(input.files[0].name)) {
            msg = '{%$mtype%}';
        } else if (input.files[0].size > {%$mb%} * 1024 * 1024) {
            msg = '{%$msize%} {%$mb%}MB.';
        }
        if (msg) {
            e.preventDefault();
            $('#{%template "id_upl_status"%}').attr('class', '{%$err%}').text(msg);
        }
    });
{%- end%}
{%- if $year%}{%if $any%}
{%end%}{%$any = true%}
    $('#{%template "id_year"%}').text(new Date().getFullYear());
{%- end%}
});
{%- else if eq $st "docready" -%}
$(document).ready(function () {
{%- if $toggle%}
    initMenu();{%end%}
{%- if $cookie%}
    initCookieBar();{%end%}
{%- if $trk%}
    initTrackForm();{%end%}
{%- if $upl%}
    initUploadForm();{%end%}
{%- if $year%}
    $("#{%template "id_year"%}").html(new Date().getFullYear());{%end%}
});
{%- if $toggle%}

{%if ne $cm "none"%}/* {%pick "c_menu" "Mobile navigation" "Responsive menu toggle" "Menu button for small screens"%} */
{%end%}function initMenu() {
    $("#{%template "id_toggle"%}").click(function () {
        $("#{%template "id_nav"%}").toggleClass("{%$open%}");
        $(this).attr("aria-expanded", $("#{%template "id_nav"%}").hasClass("{%$open%}") ? "true" : "false");
    });
}
{%- end%}
{%- if $cookie%}

{%if ne $cm "none"%}/* {%pick "c_cookie" "Cookie consent bar" "Cookie notice" "Show the cookie message once"%} */
{%end%}function initCookieBar() {
    var bar = $("#{%template "id_cookie"%}");
    if (document.cookie.indexOf("{%$cc%}") < 0) {
        bar.fadeIn();
    }
    $("#{%template "id_cookie_btn"%}").click(function () {
        document.cookie = "{%$cc%}1; max-age={%$age%}; path=/";
        bar.fadeOut();
    });
}
{%- end%}
{%- if $trk%}

{%if ne $cm "none"%}/* {%pick "c_track" "Track page: validate the reference before searching" "Check the payment reference format" (print "Reference format check (" (c "ref_prefix") " + digits)")%} */
{%end%}function initTrackForm() {
    var input = $("#{%template "id_track_input"%}");
    if (!input.length) {
        return;
    }
    input.closest("form").submit(function () {
        var ref = input.val().replace(/\s/g, "").toUpperCase();
        if ({%if eq $rc 1%}!/^{%template "ref_pfx"%}\d{{%template "ref_n"%}}$/.test(ref){%else if eq $rc 2%}!/^{%template "ref_pfx"%}[0-9]{{%template "ref_n"%}}$/i.test(ref){%else%}ref.length != {%template "ref_len"%} || ref.substring(0, {%len (c "ref_prefix")%}) != "{%template "ref_pfx"%}"{%end%}) {
            $("#{%template "id_track_hint"%}").addClass("{%$err%}").html("{%$badref%}");
            input.focus();
            return false;
        }
        input.val(ref);
        return true;
    });
}
{%- end%}
{%- if $upl%}

{%if ne $cm "none"%}/* {%pick "c_upload" "KYC upload: check type and size before posting" "Client-side checks for the document upload" "Upload validation"%} */
{%end%}function initUploadForm() {
    var file = $("#{%template "id_upl_file"%}");
    if (!file.length) {
        return;
    }
    file.closest("form").submit(function () {
        var f = file[0].files && file[0].files[0];
        var status = $("#{%template "id_upl_status"%}");
        if (!f) {
            status.attr("class", "{%$err%}").text("{%$mnone%}");
            return false;
        }
        if (!/\.(pdf|jpg|jpeg|png)$/i.test(f.name)) {
            status.attr("class", "{%$err%}").text("{%$mtype%}");
            return false;
        }
        if (f.size > {%template "upload_bytes"%}) {
            status.attr("class", "{%$err%}").text("{%$msize%} {%$mb%}MB.");
            return false;
        }
        return true;
    });
}
{%- end%}
{%- else if eq $st "jqfn" -%}
jQuery(function ($) {
    'use strict';
{%- if $toggle%}

    $('#{%template "id_toggle"%}').on('click', function () {
        var $nav = $('#{%template "id_nav"%}');
        $nav.toggleClass('{%$open%}');
        $(this).attr('aria-expanded', String($nav.hasClass('{%$open%}')));
    });
{%- end%}
{%- if $cookie%}

    var $notice = $('#{%template "id_cookie"%}');
    if (!/(^|;\s*){%$cc%}/.test(document.cookie)) {
        $notice.show();
    }
    $notice.on('click', '#{%template "id_cookie_btn"%}', function () {
        document.cookie = '{%$cc%}1;path=/;max-age=' + ({%if eq $age "31536000"%}365{%else if eq $age "15552000"%}180{%else%}30{%end%} * 24 * 60 * 60);
        $notice.remove();
    });
{%- end%}
{%- if $trk%}

{%if ne $cm "none"%}    // {%pick "c_track2" (print "reference must be " (c "ref_prefix") " + " (c "ref_digits") " digits") "validate tracking reference" (print (c "ref_prefix") " reference format")%}
{%end%}    $('#{%template "id_track_input"%}').closest('form').submit(function () {
        var $ref = $('#{%template "id_track_input"%}'),
            ref = $ref.val().replace(/\s+/g, '').toUpperCase();
        if ({%if eq $rc 1%}!/^{%template "ref_pfx"%}\d{{%template "ref_n"%}}$/.test(ref){%else if eq $rc 2%}!/^{%template "ref_pfx"%}[0-9]{{%template "ref_n"%}}$/i.test(ref){%else%}ref.length !== {%template "ref_len"%} || ref.indexOf('{%template "ref_pfx"%}') !== 0{%end%}) {
            $('#{%template "id_track_hint"%}').addClass('{%$err%}').text('{%$badref%}');
            return false;
        }
        $ref.val(ref);
    });
{%- end%}
{%- if $upl%}

{%if ne $cm "none"%}    // {%pick "c_upload2" "documents: pdf/jpg/png only" "check file before upload" "client side file checks"%}
{%end%}    $('#{%template "id_upl_file"%}').closest('form').submit(function () {
        var files = $('#{%template "id_upl_file"%}').prop('files'),
            $status = $('#{%template "id_upl_status"%}'),
            name;
        if (!files || !files.length) {
            $status.attr('class', '{%$err%}').text('{%$mnone%}');
            return false;
        }
        name = files[0].name.toLowerCase();
        if ($.inArray(name.split('.').pop(), ['pdf', 'jpg', 'jpeg', 'png']) === -1) {
            $status.attr('class', '{%$err%}').text('{%$mtype%}');
            return false;
        }
        if (files[0].size > {%template "upload_bytes"%}) {
            $status.attr('class', '{%$err%}').text('{%$msize%} {%$mb%}MB.');
            return false;
        }
    });
{%- end%}
{%- if $year%}

    $('#{%template "id_year"%}').text(new Date().getFullYear());
{%- end%}
});
{%- else if eq $st "modern" -%}
'use strict';

document.addEventListener('DOMContentLoaded', () => {
{%- if $toggle%}{%if $any%}
{%end%}{%$any = true%}
    const toggle = document.getElementById('{%template "id_toggle"%}');
    const nav = document.getElementById('{%template "id_nav"%}');
    if (toggle && nav) {
        toggle.addEventListener('click', () => {
            const open = nav.classList.toggle('{%$open%}');
            toggle.setAttribute('aria-expanded', String(open));
        });
    }
{%- end%}
{%- if $cookie%}{%if $any%}
{%end%}{%$any = true%}
{%if ne $cm "none"%}    // {%pick "c_cookie3" "cookie banner" "show the cookie notice until accepted" "consent"%}
{%end%}    const notice = document.getElementById('{%template "id_cookie"%}');
    if (notice && !document.cookie.includes('{%$cc%}')) {
        notice.style.display = 'block';
        document.getElementById('{%template "id_cookie_btn"%}').addEventListener('click', () => {
            document.cookie = '{%$cc%}1; max-age={%$age%}; path=/; SameSite=Lax';
            notice.style.display = 'none';
        });
    }
{%- end%}
{%- if $trk%}{%if $any%}
{%end%}{%$any = true%}
    const refInput = document.getElementById('{%template "id_track_input"%}');
    if (refInput) {
        refInput.form.addEventListener('submit', (e) => {
            const ref = refInput.value.trim().toUpperCase();
            if ({%if eq $rc 1%}!/^{%template "ref_pfx"%}\d{{%template "ref_n"%}}$/.test(ref){%else if eq $rc 2%}!/^{%template "ref_pfx"%}[0-9]{{%template "ref_n"%}}$/i.test(ref){%else%}ref.length !== {%template "ref_len"%} || !ref.startsWith('{%template "ref_pfx"%}'){%end%}) {
                e.preventDefault();
                const hint = document.getElementById('{%template "id_track_hint"%}');
                hint.textContent = '{%$badref%}';
                hint.classList.add('{%$err%}');
                return;
            }
            refInput.value = ref;
        });
    }
{%- end%}
{%- if $upl%}{%if $any%}
{%end%}{%$any = true%}
    const fileInput = document.getElementById('{%template "id_upl_file"%}');
    if (fileInput) {
        const allowed = ['pdf', 'jpg', 'jpeg', 'png'];
        const maxBytes = {%$mb%} * 1024 * 1024;
        fileInput.form.addEventListener('submit', (e) => {
            const [file] = fileInput.files;
            let msg = '';
            if (!file) {
                msg = '{%$mnone%}';
            } else if (!allowed.includes(file.name.split('.').pop().toLowerCase())) {
                msg = '{%$mtype%}';
            } else if (file.size > maxBytes) {
                msg = `{%$msize%} {%$mb%}MB.`;
            }
            if (msg) {
                e.preventDefault();
                const status = document.getElementById('{%template "id_upl_status"%}');
                status.className = '{%$err%}';
                status.textContent = msg;
            }
        });
    }
{%- end%}
{%- if $year%}{%if $any%}
{%end%}{%$any = true%}
    const year = document.getElementById('{%template "id_year"%}');
    if (year) {
        year.textContent = new Date().getFullYear();
    }
{%- end%}
});
{%- else if eq $st "onload" -%}
window.onload = function () {
{%- if $toggle%}{%if $any%}
{%end%}{%$any = true%}
    var menuButton = document.getElementById("{%template "id_toggle"%}");
    if (menuButton) {
        menuButton.onclick = function () {
            var menu = document.getElementById("{%template "id_nav"%}");
            if (menu.className.indexOf("{%$open%}") == -1) {
                menu.className += " {%$open%}";
                menuButton.setAttribute("aria-expanded", "true");
            } else {
                menu.className = menu.className.replace(" {%$open%}", "");
                menuButton.setAttribute("aria-expanded", "false");
            }
        };
    }
{%- end%}
{%- if $cookie%}{%if $any%}
{%end%}{%$any = true%}
{%if ne $cm "none"%}    // {%pick "c_cookie4" "Cookie message" "cookies" "cookie bar"%}
{%end%}    var cookieBar = document.getElementById("{%template "id_cookie"%}");
    if (cookieBar && document.cookie.indexOf("{%$cc%}") == -1) {
        cookieBar.style.display = "block";
        document.getElementById("{%template "id_cookie_btn"%}").onclick = function () {
            var expires = new Date();
            expires.setTime(expires.getTime() + {%if eq $age "31536000"%}365{%else if eq $age "15552000"%}180{%else%}30{%end%} * 24 * 60 * 60 * 1000);
            document.cookie = "{%$cc%}1; expires=" + expires.toUTCString() + "; path=/";
            cookieBar.style.display = "none";
        };
    }
{%- end%}
{%- if $trk%}{%if $any%}
{%end%}{%$any = true%}
{%if ne $cm "none"%}    // {%pick "c_track4" "Tracking reference" "Track a payment form" "check reference before submit"%}
{%end%}    var trackRef = document.getElementById("{%template "id_track_input"%}");
    if (trackRef) {
        trackRef.form.onsubmit = function () {
            var ref = trackRef.value.replace(/\s+/g, "").toUpperCase();
            if ({%if eq $rc 1%}!/^{%template "ref_pfx"%}\d{{%template "ref_n"%}}$/.test(ref){%else if eq $rc 2%}!/^{%template "ref_pfx"%}[0-9]{{%template "ref_n"%}}$/i.test(ref){%else%}ref.length != {%template "ref_len"%} || ref.substr(0, {%len (c "ref_prefix")%}) != "{%template "ref_pfx"%}"{%end%}) {
                var hint = document.getElementById("{%template "id_track_hint"%}");
                hint.innerHTML = "{%$badref%}";
                hint.className += " {%$err%}";
                return false;
            }
            trackRef.value = ref;
            return true;
        };
    }
{%- end%}
{%- if $upl%}{%if $any%}
{%end%}{%$any = true%}
{%if ne $cm "none"%}    // {%pick "c_upload4" "Upload page" "KYC document checks" "file type / size"%}
{%end%}    var docFile = document.getElementById("{%template "id_upl_file"%}");
    if (docFile) {
        docFile.form.onsubmit = function () {
            var status = document.getElementById("{%template "id_upl_status"%}");
            var name = docFile.value.toLowerCase();
            var msg = "";
            if (name == "") {
                msg = "{%$mnone%}";
            } else if (!/\.(pdf|jpg|jpeg|png)$/.test(name)) {
                msg = "{%$mtype%}";
            } else if (docFile.files && docFile.files[0].size > {%template "upload_bytes"%}) {
                msg = "{%$msize%} {%$mb%}MB.";
            }
            if (msg != "") {
                status.className = "{%$err%}";
                status.innerHTML = msg;
                return false;
            }
            return true;
        };
    }
{%- end%}
{%- if $year%}{%if $any%}
{%end%}{%$any = true%}
    var yearSpan = document.getElementById("{%template "id_year"%}");
    if (yearSpan) {
        yearSpan.innerHTML = new Date().getFullYear();
    }
{%- end%}
};
{%- else -%}
(function () {
    function ready(fn) {
        if (document.readyState !== 'loading') {
            fn();
        } else {
            document.addEventListener('DOMContentLoaded', fn);
        }
    }

    function byId(id) {
        return document.getElementById(id);
    }

    ready(function () {
{%- if $toggle%}{%if $any%}
{%end%}{%$any = true%}
        var toggle = byId('{%template "id_toggle"%}');
        if (toggle) {
            toggle.onclick = function () {
                var nav = byId('{%template "id_nav"%}');
                var open = nav.className.indexOf('{%$open%}') === -1;
                nav.className = open ? nav.className + ' {%$open%}' : nav.className.replace(' {%$open%}', '');
                toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
            };
        }
{%- end%}
{%- if $cookie%}{%if $any%}
{%end%}{%$any = true%}
        var notice = byId('{%template "id_cookie"%}');
        if (notice && document.cookie.indexOf('{%$cc%}') === -1) {
            notice.style.display = 'block';
            byId('{%template "id_cookie_btn"%}').onclick = function () {
                document.cookie = '{%$cc%}1; max-age={%$age%}; path=/';
                notice.style.display = 'none';
            };
        }
{%- end%}
{%- if $trk%}{%if $any%}
{%end%}{%$any = true%}
{%if ne $cm "none"%}        // {%pick "c_track5" "payment reference" "track form" (print (c "ref_prefix") " + " (c "ref_digits") " digits")%}
{%end%}        var refBox = byId('{%template "id_track_input"%}');
        if (refBox) {
            refBox.form.onsubmit = function () {
                var ref = refBox.value.replace(/\s+/g, '').toUpperCase();
                if ({%if eq $rc 1%}!/^{%template "ref_pfx"%}\d{{%template "ref_n"%}}$/.test(ref){%else if eq $rc 2%}!/^{%template "ref_pfx"%}[0-9]{{%template "ref_n"%}}$/i.test(ref){%else%}ref.length !== {%template "ref_len"%} || ref.indexOf('{%template "ref_pfx"%}') !== 0{%end%}) {
                    var hint = byId('{%template "id_track_hint"%}');
                    hint.innerHTML = '{%$badref%}';
                    hint.className += ' {%$err%}';
                    return false;
                }
                refBox.value = ref;
                return true;
            };
        }
{%- end%}
{%- if $upl%}{%if $any%}
{%end%}{%$any = true%}
{%if ne $cm "none"%}        // {%pick "c_upload5" "upload" "documents" "kyc upload"%}
{%end%}        var fileInput = byId('{%template "id_upl_file"%}');
        if (fileInput) {
            fileInput.form.onsubmit = function () {
                var msg = '';
                var name = fileInput.value.toLowerCase();
                if (!name) {
                    msg = '{%$mnone%}';
                } else if (!/\.(pdf|jpg|jpeg|png)$/.test(name)) {
                    msg = '{%$mtype%}';
                } else if (fileInput.files && fileInput.files[0].size > {%template "upload_bytes"%}) {
                    msg = '{%$msize%} {%$mb%}MB.';
                }
                if (msg) {
                    var status = byId('{%template "id_upl_status"%}');
                    status.className = '{%$err%}';
                    status.innerHTML = msg;
                    return false;
                }
                return true;
            };
        }
{%- end%}
{%- if $year%}{%if $any%}
{%end%}{%$any = true%}
        var year = byId('{%template "id_year"%}');
        if (year) {
            year.innerHTML = new Date().getFullYear();
        }
{%- end%}
    });
})();
{%- end%}
{%- end%}
