module server.remoteanisette;

import core.time : seconds;
import std.algorithm.searching : canFind;
import std.array : join;
import std.datetime.systime;
import std.file : exists, readText;
import std.format : format;
import std.json;
import std.path : buildPath;
import std.process : environment;
import std.string;

import requests;

import slf4d;

import plist;

import constants;
import server.anisettev3 : fetchV3AnisetteHeaders;
import server.anisettewebsocket : AnisetteV3UnavailableException;

// Use stateful Anisette v3 first, then support classic servers that expose
// their headers directly at GET /.
//
// Servers are picked automatically. A manual override can be set with
// SIDELOADER_ANISETTE_URL or <config>/anisette_url; set it to "local" (or
// "none") to keep using the local Android ADI libraries instead.

private immutable string[] defaultAnisetteServers = [
    "https://ani.iloader.app",
    "https://mac-ani.jkcoxson.com"
];

private string[string] headersCache;
private long lastFetchUnix = 0;
private string lastUrl;
// The login runs on a worker thread, so this must be shared across threads.
// (D's module-level variables are thread-local by default.)
__gshared string configurationPath;

void setAnisetteConfigurationPath(string path) {
    configurationPath = path;
}

private bool isLocalOnly(string value) {
    auto lower = value.strip().toLower();
    return lower == "local" || lower == "none" || lower == "off";
}

string[] anisetteServerUrls() {
    auto value = environment.get("SIDELOADER_ANISETTE_URL");
    if (value !is null && value.length > 0) {
        if (isLocalOnly(value)) {
            return [];
        }
        return [value.strip()];
    }

    if (configurationPath.length > 0) {
        auto urlFile = configurationPath.buildPath("anisette_url");
        if (exists(urlFile)) {
            auto url = readText(urlFile).strip();
            if (url.length > 0) {
                if (isLocalOnly(url)) {
                    return [];
                }
                return [url];
            }
        }
    }

    return defaultAnisetteServers.dup;
}

bool remoteAnisetteEnabled() {
    return anisetteServerUrls().length > 0;
}

string remoteAnisetteUserAgent() {
    return "akd/1.0 CFNetwork/3896.200.61 Darwin/27.2.0";
}

private string[string] fetchClassicHeaders(string url) {
    Request request = Request();
    request.sslSetVerifyPeer(false); // FIXME: SSL pin
    request.timeout = 10.seconds;

    auto response = request.get(url);
    if (response.code != 200) {
        throw new Exception(format!"Anisette server returned HTTP status %d."(response.code));
    }

    auto json = parseJSON(response.responseBody().data!string());
    if (json.type != JSONType.object) {
        throw new Exception("expected a JSON object");
    }

    string[string] headers;
    foreach (key, value; json.object) {
        if (value.type == JSONType.string) {
            headers[key] = value.str();
        }
    }
    if (!("X-Apple-I-MD" in headers) || !("X-Apple-I-MD-M" in headers)) {
        throw new Exception("the response did not contain X-Apple-I-MD/X-Apple-I-MD-M");
    }
    return headers;
}

private void fetchHeaders(string[string] applicationHeaders) {
    auto urls = anisetteServerUrls();
    if (urls.length == 0) {
        return;
    }

    auto log = getLogger();
    Exception lastError;

    foreach (url; urls) {
        Exception v3Error;
        try {
            auto headers = fetchV3AnisetteHeaders(url, configurationPath, applicationHeaders);
            headersCache = headers;
            lastFetchUnix = Clock.currTime().toUnixTime();
            lastUrl = url;
            log.infoF!"Fetched Anisette v3 headers from %s."(url);
            return;
        } catch (AnisetteV3UnavailableException ex) {
            v3Error = ex;
        } catch (Exception ex) {
            lastError = ex;
            log.warnF!"Anisette server %s v3 flow failed: %s"(url, ex.msg);
            continue;
        }
        log.debugF!"Anisette v3 request to %s failed: %s"(url, v3Error.msg);

        try {
            auto headers = fetchClassicHeaders(url);
            headersCache = headers;
            lastFetchUnix = Clock.currTime().toUnixTime();
            lastUrl = url;
            log.warnF!"Anisette v3 unavailable at %s; using legacy headers."(url);
            return;
        } catch (Exception classicError) {
            lastError = new Exception(format!"v3 failed: %s; legacy failed: %s"(
                v3Error is null ? "unknown" : v3Error.msg, classicError.msg));
            log.warnF!"Anisette server %s failed: %s"(url, lastError.msg);
        }
    }

    throw new Exception("Cannot fetch Anisette headers from any server (%s). Last error: %s".format(
        urls.join(", "), lastError is null ? "unknown" : lastError.msg));
}

private void refreshIfNeeded(string[string] applicationHeaders) {
    auto urls = anisetteServerUrls();
    if (urls.length == 0) {
        return;
    }

    auto now = Clock.currTime().toUnixTime();
    if (headersCache.length == 0 || !urls.canFind(lastUrl) || now - lastFetchUnix > 50) {
        fetchHeaders(applicationHeaders);
    }
}

void refreshRemoteAnisetteHeaders(string[string] applicationHeaders) {
    if (remoteAnisetteEnabled()) {
        fetchHeaders(applicationHeaders);
    }
}

string[string] remoteAnisetteHeaders(string[string] applicationHeaders) {
    if (!remoteAnisetteEnabled()) {
        return null;
    }
    refreshIfNeeded(applicationHeaders);
    return headersCache.dup;
}

string remoteAnisetteHeader(string key, string[string] applicationHeaders) {
    if (!remoteAnisetteEnabled()) {
        return null;
    }
    refreshIfNeeded(applicationHeaders);
    foreach (name, value; headersCache) {
        if (name == key || name.toLower() == key.toLower()) {
            return value;
        }
    }
    return null;
}

string remoteAnisetteClientInfo() {
    return macClientInfo;
}

// The "client provided data" dictionary sent inside GrandSlam requests.
Plist remoteAnisetteClientProvidedData(string[string] applicationHeaders) {
    auto headers = remoteAnisetteHeaders(applicationHeaders);
    PlistDict dict = new PlistDict();
    foreach (key; ["X-Mme-Device-Id", "X-Apple-I-MD", "X-Apple-I-MD-M"]) {
        string value;
        foreach (header, headerValue; headers) {
            if (header.toLower() == key.toLower()) {
                value = headerValue;
                break;
            }
        }
        if (value.length == 0) {
            throw new Exception(format!"Anisette response is missing required %s data."(key));
        }
        dict[key] = value.pl;
    }

    dict["bootstrap"] = "true".pl;
    dict["icscrec"] = "true".pl;
    dict["loc"] = "en_US".pl;
    dict["pbe"] = "false".pl;
    dict["prkgen"] = "true".pl;
    dict["svct"] = "iCloud".pl;
    dict["capp"] = "Xcode".pl;

    return dict;
}

// HTTP headers to put on developer/API requests. The remote server already
// provides every Anisette header, including the device identifiers.
string[string] remoteAnisetteHttpHeaders(string[string] applicationHeaders) {
    auto headers = remoteAnisetteHeaders(applicationHeaders);
    string[string] result;
    foreach (key, value; headers) {
        result[key] = value;
    }
    result["X-Mme-Client-Info"] = macClientInfo;
    result["User-Agent"] = remoteAnisetteUserAgent();
    return result;
}