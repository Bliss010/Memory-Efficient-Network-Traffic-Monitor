#ifndef TRAFFIC_SOURCE_H
#define TRAFFIC_SOURCE_H

#include <atomic>
#include <fstream>
#include <istream>
#include <string>
#include <vector>
#include "record.h"

// Where traffic comes from. Every source hands the engine one Record at a time.
//
//   replay  - a recorded file, optionally paced to real time (speed 1) or faster (speed 10)
//   follow  - a file that keeps growing, such as a Zeek conn.log (like "tail -f")
//   stdin   - lines piped from another program, such as tshark capturing an interface
//
// Line formats:
//   csv     - our format: timestamp,src_ip,dst_ip,dst_port,protocol,bytes,label
//   zeek    - Zeek conn.log (tab-separated, "#fields" header)
//   tshark  - tshark -T fields -E separator=, -e frame.time_epoch -e ip.src -e ip.dst
//             -e tcp.dstport -e udp.dstport -e ip.proto -e frame.len
//   nfdump  - NetFlow records from "nfdump -o csv" (header with ts, sa, da, dp, pr, ibyt)
//   auto    - decided from the first line (csv header, "#" Zeek header, or nfdump header)
// Live formats carry no attack labels, so their records get label 2 (unverified, not scored).

enum class LineFormat { Auto, Csv, Zeek, Tshark, Nfdump };
bool parseFormat(const std::string& name, LineFormat& out);
std::string formatName(LineFormat f);

// Turns text lines into Records. Keeps the column layout learned from header lines.
class LineParser {
public:
    explicit LineParser(LineFormat f = LineFormat::Auto) : format_(f) {}
    // Returns 1 for a record, 0 for a line that is not data (header, comment, summary), -1 for a bad line.
    int parse(const std::string& line, Record& rec);
    LineFormat format() const { return format_; }

private:
    LineFormat format_;
    std::vector<std::string> columns_;   // header names for zeek / nfdump
    int col(const std::string& name) const;
    int parseZeek(const std::string& line, Record& rec);
    int parseTshark(const std::string& line, Record& rec);
    int parseNfdump(const std::string& line, Record& rec);
};

class TrafficSource {
public:
    virtual ~TrafficSource() {}
    // Gives the next record. Returns false when the source has ended (or was stopped).
    virtual bool next(Record& rec) = 0;
    virtual std::string describe() const = 0;
    long badLines = 0;
    long lines = 0;
};

// Reads a recorded file. speed = 0 means as fast as possible; speed = 1 replays in real time,
// speed = 10 ten times faster than real time (pacing uses the records' own timestamps).
class ReplaySource : public TrafficSource {
public:
    ReplaySource(const std::string& path, LineFormat f, double speed, const std::atomic<bool>* stop = nullptr);
    bool ok() const { return opened_; }      // the file could be opened
    bool next(Record& rec) override;
    std::string describe() const override;
private:
    std::ifstream in_;
    bool opened_;
    std::string path_;
    LineParser parser_;
    double speed_;
    const std::atomic<bool>* stop_;
    bool started_ = false;
    double firstTs_ = 0;
    double wallStart_ = 0;
};

// Follows a growing file: at the end it waits for new lines instead of stopping.
class FollowSource : public TrafficSource {
public:
    FollowSource(const std::string& path, LineFormat f, const std::atomic<bool>* stop, bool fromStart = true);
    bool ok() const { return opened_; }      // the file could be opened
    bool next(Record& rec) override;
    std::string describe() const override;
private:
    std::ifstream in_;
    bool opened_;
    std::string path_;
    LineParser parser_;
    const std::atomic<bool>* stop_;
    std::string partial_;
};

// Reads lines from a stream, usually standard input fed by tshark, zeek-cut or nfdump.
class StreamSource : public TrafficSource {
public:
    StreamSource(std::istream& in, LineFormat f, const std::atomic<bool>* stop = nullptr);
    bool next(Record& rec) override;
    std::string describe() const override;
private:
    std::istream& in_;
    LineParser parser_;
    const std::atomic<bool>* stop_;
};

// Puts a slightly out-of-order stream back in time order (a "k-sorted" stream).
// Holds up to `capacity` records in a binary min-heap keyed by timestamp and always releases the earliest.
// Θ(log capacity) per record, Θ(capacity) memory. Records more than `capacity` positions out of place
// can still come out late; the engine counts those.
class ReorderSource : public TrafficSource {
public:
    ReorderSource(TrafficSource& inner, size_t capacity);
    bool next(Record& rec) override;
    std::string describe() const override;
private:
    TrafficSource& inner_;
    size_t capacity_;
    std::vector<Record> heap_;
    bool innerDone_ = false;
    void siftUp(size_t i);
    void siftDown(size_t i);
};

double wallSeconds();   // steady clock in seconds

#endif
