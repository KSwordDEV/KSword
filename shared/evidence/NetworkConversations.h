#pragma once

// ============================================================
// NetworkConversations.h
// 作用：把逐包记录归并成网络会话，并按会话给出可读内容：
// - 会话：进程、本地与远端端点、双向字节与包数、连接结果（已建立、被拒绝、没有回应）；
// - HTTP 请求与对应的响应、TLS 服务器名与指纹原文、DNS 查询与应答。
// 规则：
// - HTTP 头与 TLS ClientHello 可能跨多个报文，按 TCP 序号接续后再解码，重传的字节只算一次；
// - 抓包丢了中间一段时放弃这一段的接续，从下一个请求开头重新识别，不拼接有缺口的内容；
// - 数量有固定上限，超过时 truncated 为 true，已经归并的会话继续累计字节。
// 约束：纯计算，不依赖 Qt 与 Win32；单线程使用。
// ============================================================

#include "PacketDecode.h"

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace Ksword::Evidence::Net
{
    // PacketRef：报文在归档里的位置，用来回到原始记录核对。
    struct PacketRef
    {
        std::uint64_t segment = 0;  // 网络段号。
        std::uint64_t sequence = 0; // 段内记录序号。
    };

    // PacketInput：一条已保存的报文；bytes 在 Add 返回后不再使用。
    struct PacketInput
    {
        std::uint64_t time = 0;       // 抓包时间，FILETIME。
        bool outbound = true;         // 方向：true 为本机发出。
        std::uint32_t pid = 0;        // 归属进程，0 表示未知。
        std::uint64_t creation = 0;   // 归属进程的创建时间，0 表示只有 PID。
        bool weakPid = false;         // 归属由抓包时的端口表推测，不是系统随报文给出的。
        Bytes bytes;                  // 从 IP 头开始的报文。
        PacketRef source;             // 归档位置。
    };

    // HttpExchange：一次 HTTP 请求与它的响应。
    struct HttpExchange
    {
        std::uint64_t time = 0;           // 请求时间。
        PacketRef source;                 // 请求头结束的那个报文。
        HttpHead request;                 // 请求头。
        std::optional<HttpHead> response; // 响应头，没有抓到时为空。
    };

    // ConnectState：TCP 会话的连接结果。
    enum class ConnectState
    {
        Unknown,     // UDP，或者从会话中途开始抓包且看不出结果。
        NoAnswer,    // 只看到本机发出的连接请求。
        Refused,     // 对端拒绝了连接请求。
        Established, // 连接已经建立。
    };

    // ConnectStateKey：连接结果转稳定键：unknown、no-answer、refused、established。
    std::string_view ConnectStateKey(ConnectState state);

    // Conversation：一个五元组上的全部报文。
    struct Conversation
    {
        std::uint8_t protocol = 0;         // 6 是 TCP，17 是 UDP。
        std::string local;                 // 本地地址。
        std::string remote;                // 远端地址。
        std::uint16_t localPort = 0;       // 本地端口。
        std::uint16_t remotePort = 0;      // 远端端口。
        std::uint32_t pid = 0;             // 归属进程。
        std::uint64_t creation = 0;        // 归属进程的创建时间。
        bool weakPid = false;              // 归属是推测的。
        std::uint64_t first = 0;           // 第一个报文的时间。
        PacketRef source;                  // 第一个报文。
        std::uint64_t last = 0;            // 最后一个报文的时间。
        std::uint64_t packetsOut = 0;      // 发出的报文数。
        std::uint64_t packetsIn = 0;       // 收到的报文数。
        std::uint64_t bytesOut = 0;        // 发出的正文字节（不含 IP 与传输层头）。
        std::uint64_t bytesIn = 0;         // 收到的正文字节。
        bool inbound = false;              // 连接由对端发起。
        ConnectState state = ConnectState::Unknown; // 连接结果。
        std::string application;           // 已识别的应用协议：http、tls、dns、mdns、llmnr；没有识别时为空。
        std::vector<HttpExchange> http;    // HTTP 请求，按时间排列。
        std::optional<TlsClientHello> tls; // TLS 握手信息。
    };

    // DnsLookup：一个进程向一台服务器解析一个域名的过程。
    struct DnsLookup
    {
        std::string name;                // 域名。
        std::string type;                // 查询类型。
        std::string server;              // 应答或接收查询的服务器地址。
        std::string application;         // dns、mdns 或 llmnr。
        std::uint32_t pid = 0;           // 发出查询的进程。
        std::uint64_t creation = 0;      // 它的创建时间。
        std::uint64_t first = 0;         // 第一次查询时间。
        PacketRef source;                // 第一次查询的报文。
        std::uint64_t queries = 0;       // 查询次数。
        bool answered = false;           // 是否收到应答。
        std::uint8_t code = 0;           // 最后一次应答码。
        std::vector<DnsAnswer> answers;  // 应答记录，去重。
    };

    // NetworkConversations：归并结果。
    struct NetworkConversations
    {
        std::vector<Conversation> conversations; // 会话，按开始时间排列。
        std::vector<DnsLookup> dns;              // 域名解析，按第一次查询时间排列。
        std::uint64_t packets = 0;               // 读入的报文数。
        std::uint64_t undecoded = 0;             // 无法读取头部的报文数（分片的后续部分、其它协议等）。
        bool truncated = false;                  // 会话、请求或域名超过上限，清单不完整。
    };

    // ConversationBuilder：逐包归并器。报文按归档顺序送入。
    class ConversationBuilder final
    {
    public:
        // Add：并入一条报文。
        void Add(const PacketInput& input);

        // Finish：取出结果；之后不再使用本对象。
        NetworkConversations Finish();

    private:
        // HttpBody：正在经过的 HTTP 正文。知道它在哪里结束，才能读到同一报文里的下一条消息。
        struct HttpBody
        {
            // Kind：没有正文、长度已知、分块传输、直到连接关闭、边界丢失（等新的头部出现再继续）。
            enum class Kind { None, Length, Chunked, UntilClose, Lost } kind = Kind::None;
            std::uint64_t left = 0;             // 正文或当前分块还剩的字节数。
            std::string line;                   // 分块传输里还没收完整的长度行。
            bool lastChunk = false;             // 已经收到长度为 0 的结尾块。
            std::optional<std::size_t> exchange; // 属于第几个请求；已经认出文件类型或没有对应请求时为空。
            bool response = false;              // 正文属于响应。
            std::vector<std::uint8_t> head;     // 正文开头的几个字节，用来判断文件类型。
        };

        // Segment：一段先到的正文，前面还缺数据，等缺的部分到了再处理。
        struct Segment
        {
            std::uint32_t sequence = 0;      // 第一个字节的序号。
            std::uint32_t declared = 0;      // 按头部声明的长度，抓包截断时大于 data 的字节数。
            std::vector<std::uint8_t> data;  // 保存下来的正文。
            PacketInput input;               // 报文说明，不含正文。
        };

        // Stream：会话的一个方向，用来接续跨报文的头部。
        struct Stream
        {
            bool started = false;              // 是否已经知道下一个序号。
            std::optional<std::uint32_t> syn;  // 连接请求的序号，用来认出重传的连接请求。
            std::uint32_t next = 0;            // 下一个期望的 TCP 序号。
            std::vector<std::uint8_t> partial; // 还没有收完整的 HTTP 头或 ClientHello。
            HttpBody body;                     // 正在经过的 HTTP 正文。
            std::vector<Segment> waiting;      // 先到的后续数据。
        };

        // Entry：一个会话与它两个方向的接续状态。
        struct Entry
        {
            Conversation conversation; // 对外结果。
            Stream out;                // 本机发出方向。
            Stream in;                 // 收到方向。
        };

        // AddTcp：处理 TCP 标志与正文接续。
        void AddTcp(Entry& entry, const IpPacket& packet, const PacketInput& input);

        // AcceptSegment：处理一段正文；它前面仍有缺口时，缺的部分按没有抓到处理。
        void AcceptSegment(Entry& entry, Stream& stream, std::uint32_t sequence, std::uint32_t declared, Bytes payload, const PacketInput& input);

        // ReleaseWaiting：依次处理已经接得上的等待数据。giveUp 为真时先放弃最前面的一个缺口。
        void ReleaseWaiting(Entry& entry, Stream& stream, bool giveUp);

        // AddPayload：识别一段按顺序到达的正文。
        void AddPayload(Entry& entry, Stream& stream, Bytes payload, const PacketInput& input);

        // AcceptHead：登记一条完整的 HTTP 头部，并按它设置正文。
        void AcceptHead(Conversation& conversation, Stream& stream, HttpHead head, const PacketInput& input);

        // TakeBody：取走属于正文的字节，返回正文之后剩下的部分。
        static Bytes TakeBody(Conversation& conversation, HttpBody& body, Bytes data);

        // SkipBytes：有 count 个字节没有抓到；头部无法继续，正文按长度扣除。
        static void SkipBytes(Stream& stream, std::uint64_t count);

        // AddDns：并入一条 DNS 报文。
        void AddDns(const DnsMessage& message, const Conversation& conversation, std::string_view application, const PacketInput& input);

        // FindEntry：在同一五元组的会话里找这条报文所属的一个；需要另起会话时返回空。
        std::optional<std::size_t> FindEntry(const std::vector<std::size_t>& sessions, const IpPacket& packet, const PacketInput& input) const;

        std::map<std::tuple<std::uint8_t, std::string, std::uint16_t, std::string, std::uint16_t>, std::vector<std::size_t>> m_index; // 五元组 → 各会话的下标，按出现顺序。
        std::vector<Entry> m_entries;                                                     // 会话，按出现顺序。
        std::map<std::tuple<std::string, std::string, std::string, std::string, std::uint32_t, std::uint64_t>, std::size_t> m_names; // （协议、域名、类型、服务器、进程、创建时间）→ 下标。
        NetworkConversations m_out;                                                       // 计数与域名清单。
    };
}
