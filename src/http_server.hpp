#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace vk::http {

struct Request {
    std::string method;
    std::string path;
    std::map<std::string, std::string> headers; // lowercased keys
    std::vector<uint8_t> body;

    std::optional<std::string> header(std::string_view lower_name) const;
};

struct Response {
    int status = 200;
    std::string content_type = "application/json; charset=utf-8";
    std::string body;

    static Response json(int status, std::string body);
    static Response text(int status, std::string body);
};

struct MultipartField {
    std::string name;
    std::optional<std::string> filename;
    std::vector<uint8_t> data;
};

// Parse RFC 7578 multipart/form-data body. Throws std::runtime_error on invalid payload.
std::vector<MultipartField> parse_multipart(std::string_view content_type,
                                            const std::vector<uint8_t>& body);

using Handler = std::function<Response(const Request&)>;

class Server {
public:
    Server(std::string host, uint16_t port, size_t max_body_bytes, Handler handler);
    ~Server();

    void listen_and_serve();

private:
    std::string host_;
    size_t max_body_bytes_;
    Handler handler_;
    int listen_fd_ = -1;
    uint16_t port_;

    void handle_client(int fd);
};

} // namespace vk::http
