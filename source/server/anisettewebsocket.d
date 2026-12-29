module server.anisettewebsocket;

import std.algorithm.searching : canFind, startsWith;
import std.array : appender;
import std.base64 : Base64;
import std.conv : to;
import std.digest.sha : sha1Of;
import std.exception : assertThrown;
import std.format : format;
import std.string : indexOf, lastIndexOf, split, strip, toLower;

import core.time : seconds;
import requests.streams : SSLStream, SSLOptions;
import botan.rng.rng : RandomNumberGenerator;

private immutable size_t maxWebSocketMessageLength = 1024 * 1024;

private struct WebSocketEndpoint {
    string host;
    string hostHeader;
    string path;
    ushort port;
}

class AnisetteV3UnavailableException : Exception {
    this(string message) {
        super(message);
    }
}

private WebSocketEndpoint parseEndpoint(string baseUrl) {
    auto url = baseUrl.strip();
    if (url.startsWith("https://")) {
        url = url["https://".length .. $];
    } else if (url.startsWith("http://")) {
        throw new AnisetteV3UnavailableException(
            "Anisette v3 provisioning requires an HTTPS server.");
    } else {
        throw new AnisetteV3UnavailableException(
            "Anisette server URL must use HTTPS for v3 provisioning.");
    }

    auto pathStart = url.indexOf("/");
    auto authority = pathStart < 0 ? url : url[0 .. pathStart];
    auto pathPrefix = pathStart < 0 ? "" : url[pathStart .. $];
    if (authority.length == 0 || authority.canFind('@') || authority.canFind('#') || authority.canFind('?')) {
        throw new Exception("Anisette server URL has an invalid authority.");
    }

    string host;
    string hostHeader = authority;
    ushort port = 443;
    if (authority[0] == '[') {
        auto closingBracket = authority.indexOf("]");
        if (closingBracket < 0) {
            throw new Exception("Anisette server URL has an invalid IPv6 address.");
        }
        host = authority[1 .. closingBracket];
        auto suffix = authority[closingBracket + 1 .. $];
        if (suffix.length > 0) {
            if (suffix[0] != ':') {
                throw new Exception("Anisette server URL has an invalid port.");
            }
            port = suffix[1 .. $].to!ushort;
        }
    } else {
        auto colon = authority.lastIndexOf(":");
        if (colon >= 0) {
            if (authority[0 .. colon].canFind(':')) {
                throw new Exception("IPv6 Anisette server URLs must use brackets.");
            }
            host = authority[0 .. colon];
            port = authority[colon + 1 .. $].to!ushort;
        } else {
            host = authority;
        }
    }

    if (host.length == 0 || port == 0 || pathPrefix.canFind('#') || pathPrefix.canFind('?')) {
        throw new Exception("Anisette server URL is invalid.");
    }
    while (pathPrefix.length > 0 && pathPrefix[$ - 1] == '/') {
        pathPrefix = pathPrefix[0 .. $ - 1];
    }

    return WebSocketEndpoint(host, hostHeader, pathPrefix ~ "/v3/provisioning_session", port);
}

class AnisetteWebSocket {
private:
    SSLStream stream;
    RandomNumberGenerator rng;
    string incoming;
    bool isClosed;

    void sendAll(const(ubyte)[] data) {
        size_t sent;
        while (sent < data.length) {
            auto count = stream.send(data[sent .. $]);
            if (count <= 0) {
                throw new Exception("Anisette provisioning socket closed while sending.");
            }
            sent += cast(size_t) count;
        }
    }

    void readMore() {
        ubyte[4096] buffer;
        auto count = stream.receive(buffer[]);
        if (count <= 0) {
            throw new Exception("Anisette provisioning socket closed unexpectedly.");
        }
        incoming ~= cast(string) buffer[0 .. cast(size_t) count];
    }

    ubyte[] readExact(size_t length) {
        while (incoming.length < length) {
            readMore();
        }
        auto result = cast(ubyte[]) incoming[0 .. length];
        incoming = incoming[length .. $].dup;
        return result;
    }

    void sendFrame(ubyte opcode, const(ubyte)[] payload) {
        if (payload.length > maxWebSocketMessageLength) {
            throw new Exception("Anisette provisioning WebSocket message is too large.");
        }

        ubyte[] frame;
        frame ~= cast(ubyte) (0x80 | opcode);
        if (payload.length < 126) {
            frame ~= cast(ubyte) (0x80 | payload.length);
        } else if (payload.length <= 0xffff) {
            frame ~= 0xfe;
            frame ~= cast(ubyte) (payload.length >> 8);
            frame ~= cast(ubyte) payload.length;
        } else {
            frame ~= 0xff;
            auto length = cast(ulong) payload.length;
            foreach (shift; [56, 48, 40, 32, 24, 16, 8, 0]) {
                frame ~= cast(ubyte) (length >> shift);
            }
        }

        ubyte[4] mask;
        rng.randomize(mask.ptr, mask.length);
        frame ~= mask[];
        foreach (index, value; payload) {
            frame ~= value ^ mask[index % mask.length];
        }
        sendAll(frame);
    }

    string receiveText() {
        auto message = appender!string();
        bool fragmented;

        while (true) {
            auto header = readExact(2);
            bool finalFrame = (header[0] & 0x80) != 0;
            if ((header[0] & 0x70) != 0) {
                throw new Exception("Anisette provisioning WebSocket used unsupported extensions.");
            }

            auto opcode = cast(ubyte) (header[0] & 0x0f);
            bool masked = (header[1] & 0x80) != 0;
            if (masked) {
                throw new Exception("Anisette provisioning WebSocket sent a masked server frame.");
            }

            ulong length = header[1] & 0x7f;
            if (length == 126) {
                auto extended = readExact(2);
                length = (cast(ulong) extended[0] << 8) | extended[1];
            } else if (length == 127) {
                auto extended = readExact(8);
                length = 0;
                foreach (value; extended) {
                    length = (length << 8) | value;
                }
                if ((length & (1UL << 63)) != 0) {
                    throw new Exception("Anisette provisioning WebSocket frame has an invalid length.");
                }
            }

            bool controlFrame = opcode >= 8;
            if (length > maxWebSocketMessageLength || (controlFrame && (!finalFrame || length > 125))) {
                throw new Exception("Anisette provisioning WebSocket frame is invalid or too large.");
            }
            auto payload = readExact(cast(size_t) length);

            switch (opcode) {
                case 0:
                    if (!fragmented) {
                        throw new Exception("Unexpected WebSocket continuation frame.");
                    }
                    if (message.data.length > maxWebSocketMessageLength - payload.length) {
                        throw new Exception("Anisette provisioning WebSocket message is too large.");
                    }
                    message.put(cast(char[]) payload);
                    if (finalFrame) {
                        return message.data;
                    }
                    break;
                case 1:
                    if (fragmented) {
                        throw new Exception("Unexpected WebSocket data frame during fragmentation.");
                    }
                    if (payload.length > maxWebSocketMessageLength) {
                        throw new Exception("Anisette provisioning WebSocket message is too large.");
                    }
                    message.put(cast(char[]) payload);
                    if (finalFrame) {
                        return message.data;
                    }
                    fragmented = true;
                    break;
                case 2:
                    throw new Exception("Anisette provisioning WebSocket returned a binary message.");
                case 8:
                    sendFrame(8, payload);
                    throw new Exception("Anisette provisioning WebSocket closed unexpectedly.");
                case 9:
                    sendFrame(10, payload);
                    break;
                case 10:
                    break;
                default:
                    throw new Exception("Anisette provisioning WebSocket sent an unknown frame type.");
            }
        }
    }

public:
    this(string baseUrl) {
        auto endpoint = parseEndpoint(baseUrl);
        stream = new SSLStream(SSLOptions.init);
        scope(failure) close();
        stream.connect(endpoint.host, endpoint.port, 30.seconds);
        stream.readTimeout = 30.seconds;
        rng = RandomNumberGenerator.makeRng();

        ubyte[16] nonce;
        rng.randomize(nonce.ptr, nonce.length);
        auto key = Base64.encode(nonce[]);
        auto request = "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n"
            .format(endpoint.path, endpoint.hostHeader, key);
        sendAll(cast(const(ubyte)[]) request);

        string responseHeaders;
        while (true) {
            auto end = incoming.indexOf("\r\n\r\n");
            if (end >= 0) {
                responseHeaders = incoming[0 .. end].dup;
                incoming = incoming[end + 4 .. $].dup;
                break;
            }
            if (incoming.length > 16 * 1024) {
                throw new Exception("Anisette provisioning WebSocket response headers are too large.");
            }
            readMore();
        }

        auto lines = responseHeaders.split("\r\n");
        if (lines.length == 0 || !lines[0].startsWith("HTTP/1.1 101 ")) {
            if (lines.length > 0
                && (lines[0].startsWith("HTTP/1.1 404 ") || lines[0].startsWith("HTTP/1.1 405 "))) {
                throw new AnisetteV3UnavailableException(
                    "Anisette server does not support v3 provisioning.");
            }
            throw new Exception("Anisette server rejected the provisioning WebSocket upgrade.");
        }

        string[string] headers;
        foreach (line; lines[1 .. $]) {
            auto separator = line.indexOf(":");
            if (separator > 0) {
                headers[line[0 .. separator].strip().toLower()] = line[separator + 1 .. $].strip();
            }
        }

        auto accept = "sec-websocket-accept" in headers;
        auto upgrade = "upgrade" in headers;
        auto connection = "connection" in headers;
        if (accept is null || upgrade is null || connection is null
            || (*upgrade).toLower() != "websocket"
            || !(*connection).toLower().canFind("upgrade")) {
            throw new Exception("Anisette server returned an invalid WebSocket upgrade response.");
        }

        auto digest = sha1Of(key ~ "258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        auto expectedAccept = Base64.encode(digest[]);
        if (*accept != expectedAccept) {
            throw new Exception("Anisette server returned an invalid WebSocket accept key.");
        }
    }

    unittest {
        auto endpoint = parseEndpoint("https://anisette.example/base/path/");
        assert(endpoint.host == "anisette.example");
        assert(endpoint.hostHeader == "anisette.example");
        assert(endpoint.path == "/base/path/v3/provisioning_session");
        assert(endpoint.port == 443);

        assertThrown!Exception(parseEndpoint("http://anisette.example"));
        assertThrown!Exception(parseEndpoint("https://user@anisette.example"));
        assertThrown!Exception(parseEndpoint("https://anisette.example:0"));

        auto customPort = parseEndpoint("https://anisette.example:8443");
        assert(customPort.host == "anisette.example");
        assert(customPort.hostHeader == "anisette.example:8443");
        assert(customPort.path == "/v3/provisioning_session");
        assert(customPort.port == 8443);
    }

    void sendText(string text) {
        if (isClosed) {
            throw new Exception("Anisette provisioning WebSocket is closed.");
        }
        sendFrame(1, cast(const(ubyte)[]) text);
    }

    string nextText() {
        if (isClosed) {
            throw new Exception("Anisette provisioning WebSocket is closed.");
        }
        return receiveText();
    }

    void close() {
        if (!isClosed) {
            isClosed = true;
            stream.close();
        }
    }
}
