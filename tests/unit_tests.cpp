#include "audio.hpp"
#include "crypto.hpp"
#include "doubao.hpp"
#include "http_server.hpp"
#include "ifly.hpp"
#include "json.hpp"
#include "net.hpp"
#include "opus.hpp"
#include "pb.hpp"
#include "realtime.hpp"
#include "util.hpp"

#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

int g_failed = 0;
int g_passed = 0;

void check_eq(const std::string& got, const std::string& expected, const char* label) {
    if (got != expected) {
        std::fprintf(stderr, "FAIL [%s]\n  got:      \"%s\"\n  expected: \"%s\"\n",
                     label, got.c_str(), expected.c_str());
        ++g_failed;
    } else {
        ++g_passed;
    }
}

void check_true(bool cond, const char* label) {
    if (!cond) {
        std::fprintf(stderr, "FAIL [%s]\n", label);
        ++g_failed;
    } else {
        ++g_passed;
    }
}

void test_punctuation() {
    using namespace vk;
    check_eq(strip_punctuation("你好，世界！今天（周一）天气“不错”；对吧？"),
             "你好世界今天周一天气不错对吧", "strip_cn_1");
    check_eq(strip_punctuation("《三体》、【注】〈一〉…—～·好：‘是’。"),
             "三体注一好是", "strip_cn_2");
    check_eq(strip_punctuation("hello, world."), "hello world", "strip_en_1");
    check_eq(strip_punctuation("hello,world!How are you?"), "hello world How are you", "strip_en_2");
    check_eq(strip_punctuation("He said \"hi\" (twice); ok: fine"), "He said hi twice ok fine", "strip_en_3");
    check_eq(strip_punctuation("hello，世界。OK"), "hello世界OK", "strip_mix");
    check_eq(strip_punctuation("圆周率是3.14。"), "圆周率是3.14", "strip_decimal_1");
    check_eq(strip_punctuation("涨了1.5万，还有0.5%。"), "涨了1.5万还有0.5%", "strip_decimal_2");
    check_eq(strip_punctuation("一共1,000元，另有12,345,678个。"),
             "一共1,000元另有12,345,678个", "strip_thousands");
    check_eq(strip_punctuation("10:30开会：别迟到。"), "10:30开会别迟到", "strip_time");
    check_eq(strip_punctuation("打开https://example.com/a/b.txt。"),
             "打开https://example.com/a/b.txt", "strip_url");
    check_eq(strip_punctuation("don't stop, it's fine."), "don't stop it's fine", "strip_apostrophe");
    check_eq(strip_punctuation("好，。！？吧"), "好吧", "strip_consec_cn");
    check_eq(strip_punctuation("wait...what?!"), "wait what", "strip_consec_en");
    check_eq(strip_punctuation("  hello ,   world  "), "hello world", "strip_ws_1");
    check_eq(strip_punctuation(" ，你好 。 "), "你好", "strip_ws_2");
    check_eq(strip_punctuation("我在v1.2上试了，3.14 和 10:30 都没问题；是的。"),
             "我在v1.2上试了3.14 和 10:30 都没问题是的", "strip_mixed_ver");
    check_eq(strip_punctuation("It's v1.2, 10:30, o'clock."),
             "It's v1.2 10:30 o'clock", "strip_en_internal");
    check_eq(strip_punctuation(""), "", "strip_empty");
    check_eq(strip_punctuation("，。！？…"), "", "strip_punct_only");

    check_eq(strip_trailing_punctuation(""), "", "trail_empty");
    check_eq(strip_trailing_punctuation("。"), "", "trail_period");
    check_eq(strip_trailing_punctuation("你好，世界。"), "你好，世界", "trail_cn");
    check_eq(strip_trailing_punctuation("太棒了！！！"), "太棒了", "trail_excl");
    check_eq(strip_trailing_punctuation("你好，世界，"), "你好，世界，", "trail_comma");
    check_eq(strip_trailing_punctuation("，。！？…"), "，", "trail_comma_mix");
    check_eq(strip_trailing_punctuation("他说：“好的。”"), "他说：“好的", "trail_closer");
    check_eq(strip_trailing_punctuation("（注）"), "（注）", "trail_paren_keep");
    check_eq(strip_trailing_punctuation("（注）。"), "（注）", "trail_paren_strip");
    check_eq(strip_trailing_punctuation("你好。\n\n  "), "你好", "trail_ws_strip");
    check_eq(strip_trailing_punctuation("你好  \n"), "你好  \n", "trail_ws_keep");

    check_eq(join_sentences({"hello", "world"}), "hello world", "join_en");
    check_eq(join_sentences({"你好", "世界"}), "你好世界", "join_cn");
}

void test_crypto() {
    using namespace vk;
    // MD5 RFC 1321
    check_eq(crypto::md5_upper_hex(""), "D41D8CD98F00B204E9800998ECF8427E", "md5_empty");
    check_eq(crypto::md5_upper_hex("abc"), "900150983CD24FB0D6963F7D28E17F72", "md5_abc");

    // SHA-1
    auto s1 = crypto::sha1(reinterpret_cast<const uint8_t*>("abc"), 3);
    check_eq(hex_encode(s1.data(), s1.size(), false),
             "a9993e364706816aba3e25717850c26c9cd0d89d", "sha1_abc");

    // SHA-256
    auto s256 = crypto::sha256(reinterpret_cast<const uint8_t*>("abc"), 3);
    check_eq(hex_encode(s256.data(), s256.size(), false),
             "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "sha256_abc");

    // HMAC-SHA1 RFC 2202 test case 2 ("Jefe", "what do ya want for nothing?")
    auto h1 = crypto::hmac_sha1(
        reinterpret_cast<const uint8_t*>("Jefe"), 4,
        reinterpret_cast<const uint8_t*>("what do ya want for nothing?"), 28);
    check_eq(hex_encode(h1.data(), h1.size(), false),
             "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79", "hmac_sha1_rfc2202");

    // HMAC-SHA256 RFC 4231 test case 2
    auto h256 = crypto::hmac_sha256(
        reinterpret_cast<const uint8_t*>("Jefe"), 4,
        reinterpret_cast<const uint8_t*>("what do ya want for nothing?"), 28);
    check_eq(hex_encode(h256.data(), h256.size(), false),
             "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", "hmac_sha256_rfc4231");

    // AES-256-ECB roundtrip (including empty & non-multiple-of-16)
    const uint8_t key32[32] = {
        'D','4','Y','5','U','3','Y','2','M','0','C','0','T','7','N','4',
        'P','1','P','7','O','2','N','6','E','1','I','2','Y','1','U','6'
    };
    std::string msg = "Hello WeType ASR 语音识别测试!";
    auto enc = crypto::aes256_ecb_encrypt_pkcs7(key32, reinterpret_cast<const uint8_t*>(msg.data()), msg.size());
    auto dec = crypto::aes256_ecb_decrypt_pkcs7(key32, enc.data(), enc.size());
    check_eq(std::string(dec.begin(), dec.end()), msg, "aes256_ecb_roundtrip");

    auto enc0 = crypto::aes256_ecb_encrypt_pkcs7(key32, nullptr, 0);
    check_true(enc0.size() == 16, "aes256_ecb_empty_pad");
    auto dec0 = crypto::aes256_ecb_decrypt_pkcs7(key32, enc0.data(), enc0.size());
    check_true(dec0.empty(), "aes256_ecb_empty_dec");

    // AES-128-CBC NIST known vector (single block + PKCS7)
    const uint8_t key16[16] = {
        0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
    };
    const uint8_t iv16[16] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
    };
    const uint8_t pt16[16] = {
        0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a
    };
    auto cbc = crypto::aes128_cbc_encrypt_pkcs7(key16, iv16, pt16, 16);
    check_true(cbc.size() == 32, "aes128_cbc_len");
    check_eq(hex_encode(cbc.data(), 16, false),
             "7649abac8119b246cee98e9b12e9197d", "aes128_cbc_nist_block1");

    // CRC-32 ("123456789" -> 0xCBF43926)
    uint32_t crc = crypto::crc32(reinterpret_cast<const uint8_t*>("123456789"), 9);
    check_true(crc == 0xCBF43926u, "crc32_standard");

    // Hash-chained deflate_raw compresses repetitive data well
    std::string rep;
    for (int i = 0; i < 40; ++i) rep += "voicekey-asr-server deflate payload 0123456789 ";
    auto defl = crypto::deflate_raw(reinterpret_cast<const uint8_t*>(rep.data()), rep.size());
    check_true(!defl.empty() && defl.size() < rep.size() / 4, "deflate_raw_compresses");

    // Fast thread-local PRNG produces distinct non-zero blocks
    uint8_t r1[16]{}, r2[16]{};
    fast_random_bytes(r1, sizeof(r1));
    fast_random_bytes(r2, sizeof(r2));
    check_true(std::memcmp(r1, r2, sizeof(r1)) != 0, "fast_random_bytes_distinct");

    // Snappy roundtrip
    std::string big;
    for (int i = 0; i < 30; ++i) big += "voicekey-asr-server snappy payload ";
    auto sc = crypto::snappy::compress(reinterpret_cast<const uint8_t*>(big.data()), big.size());
    auto sd = crypto::snappy::decompress(sc.data(), sc.size());
    check_eq(std::string(sd.begin(), sd.end()), big, "snappy_roundtrip");

    // secp128r1 ECDH symmetry
    auto [k1, pub1] = crypto::secp128r1::keypair();
    auto [k2, pub2] = crypto::secp128r1::keypair();
    check_true(pub1.size() == 66 && pub2.size() == 66, "secp128r1_pub_len");
    auto s_ab = crypto::secp128r1::shared_x(k1, pub2);
    auto s_ba = crypto::secp128r1::shared_x(k2, pub1);
    check_eq(s_ab, s_ba, "secp128r1_ecdh_symmetry");
    check_true(s_ab.size() == 32, "secp128r1_shared_len");
}

void test_pb_and_json() {
    using namespace vk;
    pb::PBuf inner;
    inner.s(1, "hello").v(2, 123456789ULL);
    pb::PBuf outer;
    outer.m(1, inner).kv(5, "Content-Type", "application/octet-stream");
    auto f = pb::parse(outer.data);
    auto ib = f.bytes(1);
    check_true(ib.has_value(), "pb_outer_bytes");
    auto fi = pb::parse(*ib);
    check_eq(fi.str(1).value_or(""), "hello", "pb_inner_str");
    check_true(fi.varint(2) == std::optional<uint64_t>(123456789ULL), "pb_inner_varint");

    auto j = Json::parse(R"({"text":"你好\u4e16\u754c","arr":[1,true,null,"a\"b"],"num":3.5})");
    check_true(j.has_value(), "json_parse");
    check_eq((*j)["text"].as_string().value_or(""), "你好世界", "json_unicode_escape");
    check_true((*j)["arr"][0].as_i64() == std::optional<int64_t>(1), "json_arr_int");
    check_true((*j)["arr"][1].as_bool() == std::optional<bool>(true), "json_arr_bool");
    check_eq((*j)["arr"][3].as_string().value_or(""), "a\"b", "json_escaped_quote");
    auto j2 = Json::parse(j->dump());
    check_true(j2.has_value() && (*j2)["text"].as_string() == std::optional<std::string>("你好世界"), "json_roundtrip");
}

void test_engines_transcript() {
    using namespace vk;
    DoubaoTranscript dt;
    auto shown = dt.update(R"({"results":[
        {"text":"第一句","index":0,"is_interim":false,"is_vad_finished":true},
        {"text":"还没定稿","index":1,"is_interim":true}
    ]})");
    check_eq(shown.value_or(""), "第一句还没定稿", "doubao_transcript_shown");
    check_eq(dt.result(), "第一句还没定稿", "doubao_transcript_result");

    std::map<int64_t, std::string> segs;
    auto v1 = Json::parse(R"({"data":{"result":{"sn":1,"pgs":"apd","ws":[{"cw":[{"w":"你好"}]}]}}})");
    auto v2 = Json::parse(R"({"data":{"result":{"sn":2,"pgs":"rpl","rg":[1,1],"ws":[{"cw":[{"w":"您好，世界"}]}]}}})");
    check_eq(ifly_pgs_text(segs, *v1).value_or(""), "你好", "ifly_pgs_apd");
    check_eq(ifly_pgs_text(segs, *v2).value_or(""), "您好，世界", "ifly_pgs_rpl");
}

void test_audio_and_multipart() {
    using namespace vk;

    // Build synthetic 16kHz 16-bit mono WAV (0.1s = 1600 samples = 5 frames)
    std::vector<uint8_t> wav;
    auto put32 = [&](uint32_t v) {
        wav.push_back(v & 0xFF); wav.push_back((v >> 8) & 0xFF);
        wav.push_back((v >> 16) & 0xFF); wav.push_back((v >> 24) & 0xFF);
    };
    auto put16 = [&](uint16_t v) {
        wav.push_back(v & 0xFF); wav.push_back((v >> 8) & 0xFF);
    };
    uint32_t num_samples = 1600;
    uint32_t data_bytes = num_samples * 2;
    wav.insert(wav.end(), {'R','I','F','F'});
    put32(36 + data_bytes);
    wav.insert(wav.end(), {'W','A','V','E','f','m','t',' '});
    put32(16);
    put16(1); // PCM
    put16(1); // mono
    put32(16000);
    put32(32000);
    put16(2);
    put16(16);
    wav.insert(wav.end(), {'d','a','t','a'});
    put32(data_bytes);
    for (uint32_t i = 0; i < num_samples; ++i) {
        int16_t s = static_cast<int16_t>(10000.0 * std::sin(2.0 * 3.14159265 * 440.0 * i / 16000.0));
        put16(static_cast<uint16_t>(s));
    }

    auto frames = audio::decode_wav_frames(wav.data(), wav.size());
    check_true(frames.size() == 5, "wav_16k_frame_count");
    check_true(frames[0].size() == audio::FRAME, "wav_frame_len");
    // Verify 16kHz fast path preserves exact PCM sample values
    int16_t expected_s1 = static_cast<int16_t>(10000.0 * std::sin(2.0 * 3.14159265 * 440.0 * 1 / 16000.0));
    check_true(frames[0][1] == expected_s1, "wav_16k_fastpath_exact");

    // Polyphase resampler accuracy test (24kHz -> 16kHz and 44.1kHz -> 16kHz)
    {
        audio::Framer f24(24000);
        std::vector<float> s24(24000); // 1.0s @ 24kHz, 440Hz sine
        for (size_t i = 0; i < s24.size(); ++i) {
            s24[i] = 0.5f * std::sin(2.0f * 3.14159265f * 440.0f * static_cast<float>(i) / 24000.0f);
        }
        auto out24 = f24.push(s24);
        if (auto tail = f24.flush()) out24.push_back(std::move(*tail));
        check_true(out24.size() == 50, "framer_24k_frame_count");
        // Verify mid-stream sample matches 440Hz sine at 16kHz within small tolerance
        size_t idx = 4000; // 0.25s
        float got_s = static_cast<float>(out24[idx / audio::FRAME][idx % audio::FRAME]) / 32767.0f;
        float exp_s = 0.5f * std::sin(2.0f * 3.14159265f * 440.0f * static_cast<float>(idx) / 16000.0f);
        check_true(std::fabs(got_s - exp_s) < 0.02f, "framer_24k_accuracy");

        audio::Framer f44(44100);
        std::vector<float> s44(44100);
        for (size_t i = 0; i < s44.size(); ++i) {
            s44[i] = 0.5f * std::sin(2.0f * 3.14159265f * 440.0f * static_cast<float>(i) / 44100.0f);
        }
        auto out44 = f44.push(s44);
        if (auto tail = f44.flush()) out44.push_back(std::move(*tail));
        check_true(out44.size() == 50, "framer_44k_frame_count");
        float got44 = static_cast<float>(out44[idx / audio::FRAME][idx % audio::FRAME]) / 32767.0f;
        check_true(std::fabs(got44 - exp_s) < 0.02f, "framer_44k_accuracy");
    }

    // AudioChannel lazy wake pipe & push_batch test
    {
        auto ch_w = std::make_shared<audio::AudioChannel>();
        ch_w->push(std::vector<int16_t>(audio::FRAME, 7));
        int wfd = ch_w->wake_fd();
        check_true(wfd >= 0, "channel_lazy_wake_fd");
        ch_w->drain_wake();
        std::vector<int16_t> out;
        bool eof = false;
        check_true(ch_w->try_recv(out, &eof) && out[0] == 7 && !eof, "channel_try_recv");
        ch_w->close();
        check_true(!ch_w->try_recv(out, &eof) && eof, "channel_eof");
    }

    // Lead silence padding test (fast mode: inline zero-thread recv & try_recv)
    audio::set_fast_mode(true);
    auto ch = std::make_shared<audio::AudioChannel>();
    for (int16_t i = 0; i < 5; ++i) {
        ch->push(std::vector<int16_t>(audio::FRAME, i));
    }
    ch->close();
    audio::Lead lead(ch);
    std::vector<int16_t> got;
    while (auto f = lead.recv()) {
        got.push_back((*f)[0]);
    }
    check_true(got.size() == 15 && got[0] == 0 && got[9] == 0 && got[10] == 0 && got[14] == 4,
               "lead_pads_10_silence_frames");

    auto ch2 = std::make_shared<audio::AudioChannel>();
    ch2->push(std::vector<int16_t>(audio::FRAME, 42));
    ch2->close();
    audio::Lead lead2(ch2);
    size_t lead2_count = 0;
    int16_t lead2_last = 0;
    std::vector<int16_t> tf;
    bool teof = false;
    while (lead2.try_recv(tf, &teof)) {
        ++lead2_count;
        lead2_last = tf[0];
    }
    check_true(teof && lead2_count == 11 && lead2_last == 42, "lead_try_recv_inline");

    // Multipart parser test
    std::string ct = "multipart/form-data; boundary=----TestBoundary";
    std::string mp =
        "------TestBoundary\r\n"
        "Content-Disposition: form-data; name=\"model\"\r\n\r\n"
        "qwen\r\n"
        "------TestBoundary\r\n"
        "Content-Disposition: form-data; name=\"file\"; filename=\"sample.wav\"\r\n"
        "Content-Type: audio/wav\r\n\r\n"
        "RIFF1234\r\n"
        "------TestBoundary--\r\n";
    std::vector<uint8_t> mp_bytes(mp.begin(), mp.end());
    auto fields = http::parse_multipart(ct, mp_bytes);
    check_true(fields.size() == 2, "multipart_count");
    check_eq(fields[0].name, "model", "multipart_field0_name");
    check_eq(std::string(fields[0].data.begin(), fields[0].data.end()), "qwen", "multipart_field0_val");
    check_eq(fields[1].name, "file", "multipart_field1_name");
    check_eq(fields[1].filename.value_or(""), "sample.wav", "multipart_field1_filename");
    check_eq(std::string(fields[1].data.begin(), fields[1].data.end()), "RIFF1234", "multipart_field1_val");

    // Zero-copy multipart views
    auto views = http::parse_multipart_views(ct, mp_bytes);
    check_true(views.size() == 2 &&
               views[1].data >= mp_bytes.data() &&
               views[1].data < mp_bytes.data() + mp_bytes.size() &&
               std::string_view(reinterpret_cast<const char*>(views[1].data), views[1].size) == "RIFF1234",
               "multipart_zero_copy_views");

    // URL parser test
    auto u = net::parse_url("wss://wetype.weixin.qq.com/");
    check_true(u.tls && u.port == 443 && u.host == "wetype.weixin.qq.com" && u.target == "/", "url_parse_wss");

    // Static libopus encoder test
    Opus opus_enc(Opus::AUDIO, 64000, 9);
    auto encoded = opus_enc.encode(frames[0]);
    check_true(!encoded.empty() && encoded.size() < 4000, "static_opus_encode");

    auto bd_enc = Opus::baidu();
    auto bd_pkt = bd_enc.encode_bd(frames[0]);
    check_true(bd_pkt.size() > 8, "static_opus_baidu_encode_bd");
}

void test_realtime_helpers() {
    using namespace vk;

    // base64_decode roundtrip
    std::string raw = "Hello, Realtime WebSocket API! \x00\x01\xfe\xff";
    std::string b64 = base64_encode(raw);
    auto dec = base64_decode(b64);
    check_true(dec.has_value(), "base64_decode_ok");
    check_eq(std::string(dec->begin(), dec->end()), raw, "base64_decode_roundtrip");
    check_true(!base64_decode("invalid!!==").has_value(), "base64_decode_invalid");

    // query string parsing
    auto q = parse_query_string("intent=transcription&model=qwen&api_key=sk%2D123+abc");
    check_eq(q["intent"], "transcription", "query_intent");
    check_eq(q["model"], "qwen", "query_model");
    check_eq(q["api_key"], "sk-123 abc", "query_decode");

    // compute_delta incremental streaming
    std::string emitted;
    check_eq(realtime::compute_delta(emitted, "你好"), "你好", "delta_first");
    check_eq(realtime::compute_delta(emitted, "你好"), "", "delta_noop");
    check_eq(realtime::compute_delta(emitted, "你好世界"), "世界", "delta_append");
    check_eq(realtime::compute_delta(emitted, "你好，世界今天"), "今天", "delta_revision_growth");

    // G.711 mu-law / A-law silence & range
    check_true(std::fabs(realtime::decode_ulaw(0xFF)) < 0.01f, "ulaw_silence");
    check_true(std::fabs(realtime::decode_alaw(0xD5)) < 0.01f, "alaw_silence");

    // check_upgrade auth & subprotocol
    realtime::ServerHooks hooks;
    hooks.api_key = "sk-secret";
    hooks.default_model = "qwen";

    http::Request req;
    req.method = "GET";
    req.path = "/wrong";
    std::string proto;
    auto rej404 = realtime::check_upgrade(hooks, req, proto);
    check_true(rej404.has_value() && rej404->status == 404, "rt_auth_404");

    req.path = "/v1/realtime";
    auto rej401 = realtime::check_upgrade(hooks, req, proto);
    check_true(rej401.has_value() && rej401->status == 401, "rt_auth_401");

    req.headers["sec-websocket-protocol"] = "realtime, openai-insecure-api-key.sk-secret, openai-beta.realtime-v1";
    auto ok_proto = realtime::check_upgrade(hooks, req, proto);
    check_true(!ok_proto.has_value(), "rt_auth_subprotocol_ok");
    check_eq(proto, "realtime", "rt_selected_subprotocol");

    req.headers.clear();
    req.query = "intent=transcription&api_key=sk-secret";
    proto.clear();
    check_true(!realtime::check_upgrade(hooks, req, proto).has_value(), "rt_auth_query_ok");
}

void test_dns_resolver() {
    using namespace vk::net::dns;

    // 1. Build query packet
    auto q = build_query(0x1234, "wetype.weixin.qq.com", 1);
    check_true(q.size() == 12 + 22 + 4, "dns_query_len");
    check_true(q[0] == 0x12 && q[1] == 0x34 && q[2] == 0x01 && q[5] == 0x01, "dns_query_hdr");

    // 2. Parse synthetic compressed DNS response (CNAME + A record using 0xC0 pointers)
    std::vector<uint8_t> pkt = {
        0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        // Question: a.example.com (offset 12)
        1, 'a', 7, 'e','x','a','m','p','l','e', 3, 'c','o','m', 0,
        0x00, 0x01, 0x00, 0x01,
        // Answer 1: CNAME -> b.example.com (pointer to 12, then 1 'b' + pointer to 14)
        0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04,
        1, 'b', 0xC0, 0x0E,
        // Answer 2: A 93.184.216.34 (TTL=60)
        0xC0, 0x2B, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04,
        93, 184, 216, 34
    };
    auto ans = parse_response(pkt.data(), pkt.size(), 0x1234);
    check_true(ans.has_value(), "dns_parse_ok");
    check_eq(ans->cname, "b.example.com", "dns_parse_cname");
    check_true(ans->addrs.size() == 1 && ans->addrs[0].addr[0] == 93 && ans->addrs[0].addr[3] == 34, "dns_parse_a");
    check_true(ans->min_ttl == 60, "dns_parse_ttl");
    check_true(!parse_response(pkt.data(), pkt.size(), 0x9999).has_value(), "dns_parse_wrong_txid");

    // 3. /etc/resolv.conf parser
    auto ns = parse_resolv_conf("# comment\nsearch local\nnameserver 1.1.1.1\nnameserver 2606:4700:4700::1111 # v6\n");
    check_true(ns.size() == 2 && ns[0].addr[0] == 1 && ns[0].addr[3] == 1, "dns_resolv_conf");

    // 4. /etc/hosts parser
    auto hosts = parse_hosts("127.0.0.1 localhost myhost.local # comment\n10.0.0.5 API.TEST\n", "api.test");
    check_true(hosts.size() == 1 && hosts[0].addr[0] == 10 && hosts[0].addr[3] == 5, "dns_hosts_match");

    // 5. Numeric IP literal fast path
    auto lit = resolve("1.1.1.1", 1000);
    check_true(lit.size() == 1 && lit[0].addr[0] == 1 && lit[0].addr[3] == 1, "dns_ip_literal");
}

} // namespace

int main() {
    test_punctuation();
    test_crypto();
    test_pb_and_json();
    test_engines_transcript();
    test_audio_and_multipart();
    test_realtime_helpers();
    test_dns_resolver();

    std::printf("Unit tests finished: %d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
