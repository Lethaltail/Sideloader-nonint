module server.anisettev3;

import std.base64 : Base64;
import core.time : seconds;
import std.digest.sha : sha1Of, sha256Of;
import std.file : exists, mkdirRecurse, readText, write;
import std.format : format;
import std.json;
import std.path : buildPath;
import std.string : strip, toStringz;
import std.algorithm.searching : canFind;

import botan.rng.rng : RandomNumberGenerator;
import plist;
import requests;

import constants : macClientInfo;
import server.anisettewebsocket : AnisetteWebSocket, AnisetteV3UnavailableException;

private immutable string urlBagEndpoint = "https://gsa.apple.com/grandslam/GsService2/lookup";
private immutable string provisioningError = "Anisette v3 provisioning failed.";

private struct AnisetteState {
    string identifier;
    string adiPb;
}

private class AnisetteNeedsProvisioningException : Exception {
    this() {
        super("The Anisette server requires reprovisioning.");
    }
}

private string hexEncode(const(ubyte)[] bytes) {
    static immutable char[] digits = "0123456789abcdef";
    auto output = new char[bytes.length * 2];
    foreach (index, value; bytes) {
        output[index * 2] = digits[value >> 4];
        output[index * 2 + 1] = digits[value & 0x0f];
    }
    return cast(string) output;
}

private ubyte[] decodeBase64(string value, string field) {
    try {
        auto decoded = Base64.decode(value);
        if (decoded.length == 0) {
            throw new Exception(format!"Anisette state field %s is empty."(field));
        }
        return decoded;
    } catch (Exception ex) {
        throw new Exception(format!"Anisette state field %s is invalid: %s"(field, ex.msg));
    }
}

private string statePath(string serverUrl, string configurationPath) {
    auto hash = sha1Of(serverUrl.strip());
    auto filename = "anisette-v3-" ~ hexEncode(hash[]) ~ ".json";
    return configurationPath.buildPath("anisette-v3").buildPath(filename);
}

private void restrictPermissions(string path, bool directory = false) {
    version (Posix) {
        import core.sys.posix.sys.stat : chmod, S_IRUSR, S_IWUSR, S_IRWXU;
        import core.sys.posix.sys.types : mode_t;
        auto mode = directory ? S_IRWXU : S_IRUSR | S_IWUSR;
        // mode_t is narrower than int on macOS.
        if (chmod(path.toStringz(), cast(mode_t) mode) != 0) {
            throw new Exception("Failed to restrict permissions on Anisette state.");
        }
    }
}

private AnisetteState loadOrCreateState(string serverUrl, string configurationPath) {
    auto directory = configurationPath.buildPath("anisette-v3");
    if (!exists(directory)) {
        mkdirRecurse(directory);
    }
    restrictPermissions(directory, true);

    auto path = statePath(serverUrl, configurationPath);
    if (!exists(path)) {
        ubyte[16] identifier;
        auto rng = RandomNumberGenerator.makeRng();
        rng.randomize(identifier.ptr, identifier.length);
        return AnisetteState(Base64.encode(identifier[]), null);
    }

    restrictPermissions(path);
    auto data = parseJSON(readText(path));
    if (data.type != JSONType.object) {
        throw new Exception("The saved Anisette v3 state is not a JSON object.");
    }

    auto identifierValue = "identifier" in data.object;
    auto adiPbValue = "adi_pb" in data.object;
    if (identifierValue is null || adiPbValue is null
        || identifierValue.type != JSONType.string || adiPbValue.type != JSONType.string) {
        throw new Exception("The saved Anisette v3 state is missing required fields.");
    }

    auto identifierBytes = decodeBase64(identifierValue.str(), "identifier");
    if (identifierBytes.length != 16) {
        throw new Exception("The saved Anisette v3 identifier has an invalid length.");
    }
    auto adiPbBytes = decodeBase64(adiPbValue.str(), "adi_pb");
    return AnisetteState(Base64.encode(identifierBytes), Base64.encode(adiPbBytes));
}

private void saveState(string serverUrl, string configurationPath, AnisetteState state) {
    auto path = statePath(serverUrl, configurationPath);
    auto json = `{"identifier":"` ~ state.identifier ~ `","adi_pb":"` ~ state.adiPb ~ `"}`;
    write(path, json);
    restrictPermissions(path);
}

private string deviceId(AnisetteState state) {
    auto identifier = decodeBase64(state.identifier, "identifier");
    if (identifier.length != 16) {
        throw new Exception("The Anisette v3 identifier has an invalid length.");
    }
    auto hex = hexEncode(identifier);
    return hex[0 .. 8] ~ "-" ~ hex[8 .. 12] ~ "-" ~ hex[12 .. 16] ~ "-"
        ~ hex[16 .. 20] ~ "-" ~ hex[20 .. $];
}

private string localUserId(AnisetteState state) {
    auto identifier = decodeBase64(state.identifier, "identifier");
    if (identifier.length != 16) {
        throw new Exception("The Anisette v3 identifier has an invalid length.");
    }
    auto digest = sha256Of(identifier);
    return hexEncode(digest[]);
}

private Request newAppleRequest(string[string] applicationHeaders) {
    Request request = Request();
    request.sslSetVerifyPeer(true);
    request.addHeaders([
        "Content-Type": "text/x-xml-plist",
        "Accept": "text/x-xml-plist",
        "Connection": "close",
        "X-Mme-Client-Info": macClientInfo,
        "User-Agent": "akd/1.0 CFNetwork/3896.200.61 Darwin/27.2.0"
    ]);
    request.addHeaders(applicationHeaders);
    return request;
}

private PlistDict responseDictionary(string responseText) {
    auto responsePlist = Plist.fromXml(responseText);
    if (responsePlist is null || responsePlist.nodeType() != PlistType.PLIST_DICT) {
        throw new Exception("Apple returned an invalid plist during Anisette provisioning.");
    }
    auto responseValue = "Response" in responsePlist.dict();
    if (responseValue is null || responseValue.nodeType() != PlistType.PLIST_DICT) {
        throw new Exception("Apple's provisioning response is missing its Response dictionary.");
    }
    return responseValue.dict();
}

private string[string] fetchUrlBag(string[string] applicationHeaders) {
    auto request = newAppleRequest(applicationHeaders);
    auto response = request.get(urlBagEndpoint);
    if (response.code != 200) {
        throw new Exception(format!"Apple's URL-bag request returned HTTP status %d."(response.code));
    }

    auto plist = Plist.fromXml(response.responseBody().data!string());
    if (plist is null || plist.nodeType() != PlistType.PLIST_DICT) {
        throw new Exception("Apple returned an invalid URL-bag plist.");
    }
    auto urlsValue = "urls" in plist.dict();
    if (urlsValue is null || urlsValue.nodeType() != PlistType.PLIST_DICT) {
        throw new Exception("Apple's URL bag is missing its urls dictionary.");
    }

    string[string] urls;
    foreach (key, value; urlsValue.dict().native()) {
        urls[key] = value.str().native();
    }
    return urls;
}

private string provisioningPost(string url, Plist body, AnisetteState state,
    string[string] applicationHeaders) {
    auto request = newAppleRequest(applicationHeaders);
    request.addHeaders([
        "X-Apple-I-MD-LU": localUserId(state),
        "X-Mme-Device-Id": deviceId(state)
    ]);
    auto response = request.post(url, body.toXml(), "text/x-xml-plist");
    if (response.code != 200) {
        throw new Exception(format!"Apple's provisioning request returned HTTP status %d."(response.code));
    }
    return response.responseBody().data!string();
}

private JSONValue parseProvisioningMessage(string text) {
    auto message = parseJSON(text);
    if (message.type != JSONType.object) {
        throw new Exception("Anisette server returned an invalid provisioning message.");
    }
    auto result = "result" in message.object;
    if (result is null || result.type != JSONType.string) {
        throw new Exception("Anisette server provisioning message is missing its result.");
    }
    return message;
}

private string[string] jsonHeaders(string url, AnisetteState state) {
    Request request = Request();
    request.sslSetVerifyPeer(true);
    request.timeout = 30.seconds;
    request.addHeaders([
        "Content-Type": "application/json",
        "Accept": "application/json"
    ]);
    auto body = `{"identifier":"` ~ state.identifier ~ `","adi_pb":"` ~ state.adiPb ~ `"}`;
    auto response = request.post(url, body, "application/json");
    if (response.code == 404 || response.code == 405) {
        throw new AnisetteV3UnavailableException(
            "Anisette server does not support v3/get_headers.");
    }
    if (response.code != 200) {
        throw new Exception(format!"Anisette server returned HTTP status %d for v3/get_headers."(response.code));
    }

    auto data = parseJSON(response.responseBody().data!string());
    if (data.type != JSONType.object) {
        throw new Exception("Anisette server returned an invalid v3/get_headers response.");
    }

    auto result = "result" in data.object;
    if (result !is null && result.type == JSONType.string && result.str() == "GetHeadersError") {
        auto message = "message" in data.object;
        if (message !is null && message.type == JSONType.string && message.str().canFind("-45061")) {
            throw new AnisetteNeedsProvisioningException();
        }
        throw new Exception("Anisette server rejected the v3/get_headers request.");
    }

    string[string] headers;
    foreach (key; ["X-Apple-I-MD", "X-Apple-I-MD-M"]) {
        auto value = key in data.object;
        if (value is null || value.type != JSONType.string || value.str().length == 0) {
            throw new Exception(format!"Anisette server response is missing %s."(key));
        }
        headers[key] = value.str();
    }
    headers["X-Mme-Device-Id"] = deviceId(state);
    // Required by the 2FA endpoints.
    auto routingInfo = "X-Apple-I-MD-RINFO" in data.object;
    headers["X-Apple-I-MD-RINFO"] = routingInfo !is null && routingInfo.type == JSONType.string
        ? routingInfo.str() : "17106176";
    return headers;
}

private void provisionState(string serverUrl, string configurationPath, AnisetteState* state,
    string[string] applicationHeaders) {
    auto urls = fetchUrlBag(applicationHeaders);
    auto startUrl = "midStartProvisioning" in urls;
    auto finishUrl = "midFinishProvisioning" in urls;
    if (startUrl is null || finishUrl is null) {
        throw new Exception("Apple's URL bag is missing provisioning endpoints.");
    }

    auto socket = new AnisetteWebSocket(serverUrl);
    scope(exit) socket.close();
    while (true) {
        auto message = parseProvisioningMessage(socket.nextText());
        auto result = message["result"].str();
        switch (result) {
            case "GiveIdentifier":
                socket.sendText(`{"identifier":"` ~ state.identifier ~ `"}`);
                break;
            case "GiveStartProvisioningData": {
                auto body = dict("Header", dict(), "Request", dict());
                auto response = responseDictionary(provisioningPost(*startUrl, body, *state, applicationHeaders));
                auto spim = "spim" in response;
                if (spim is null || spim.nodeType() != PlistType.PLIST_STRING) {
                    throw new Exception("Apple's start-provisioning response is missing spim.");
                }
                socket.sendText(`{"spim":"` ~ spim.str().native() ~ `"}`);
                break;
            }
            case "GiveEndProvisioningData": {
                auto cpim = "cpim" in message.object;
                if (cpim is null || cpim.type != JSONType.string || cpim.str().length == 0) {
                    throw new Exception("Anisette server's end-provisioning message is missing cpim.");
                }
                auto body = dict("Header", dict(), "Request", dict("cpim", cpim.str()));
                auto response = responseDictionary(provisioningPost(*finishUrl, body, *state, applicationHeaders));
                auto ptm = "ptm" in response;
                auto trustKey = "tk" in response;
                if (ptm is null || ptm.nodeType() != PlistType.PLIST_STRING
                    || trustKey is null || trustKey.nodeType() != PlistType.PLIST_STRING) {
                    throw new Exception("Apple's finish-provisioning response is missing required fields.");
                }
                socket.sendText(`{"ptm":"` ~ ptm.str().native() ~ `","tk":"` ~ trustKey.str().native() ~ `"}`);
                break;
            }
            case "ProvisioningSuccess": {
                auto adiPb = "adi_pb" in message.object;
                if (adiPb is null || adiPb.type != JSONType.string) {
                    throw new Exception("Anisette server's provisioning response is missing adi_pb.");
                }
                auto adiPbBytes = decodeBase64(adiPb.str(), "adi_pb");
                state.adiPb = Base64.encode(adiPbBytes);
                saveState(serverUrl, configurationPath, *state);
                return;
            }
            case "Timeout":
                throw new Exception("Anisette server timed out while provisioning.");
            case "InvalidIdentifier":
                throw new Exception("Anisette server rejected the v3 identifier.");
            case "StartProvisioningError":
            case "EndProvisioningError": {
                auto details = "message" in message.object;
                auto error = details !is null && details.type == JSONType.string
                    ? details.str() : provisioningError;
                throw new Exception(format!"Anisette v3 provisioning failed: %s"(error));
            }
            default:
                throw new Exception("Anisette server returned an unknown provisioning message.");
        }
    }
}

string[string] fetchV3AnisetteHeaders(string serverUrl, string configurationPath,
    string[string] applicationHeaders) {
    auto state = loadOrCreateState(serverUrl, configurationPath);
    if (state.adiPb.length == 0) {
        provisionState(serverUrl, configurationPath, &state, applicationHeaders);
    }

    auto headersUrl = serverUrl.strip();
    while (headersUrl.length > 0 && headersUrl[$ - 1] == '/') {
        headersUrl = headersUrl[0 .. $ - 1];
    }
    headersUrl ~= "/v3/get_headers";

    try {
        return jsonHeaders(headersUrl, state);
    } catch (AnisetteNeedsProvisioningException) {
        state.adiPb = null;
        provisionState(serverUrl, configurationPath, &state, applicationHeaders);
        return jsonHeaders(headersUrl, state);
    }
}
