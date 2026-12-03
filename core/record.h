#ifndef RECORD_H
#define RECORD_H

#include <string>

// One network flow from our CSV format:
// timestamp,src_ip,dst_ip,dst_port,protocol,bytes,label
struct Record {
    double timestamp = 0;
    std::string src;
    std::string dst;
    int dstPort = 0;
    int protocol = 0;
    long long bytes = 0;   // 64-bit: on Windows a long is only 32 bits
    int label = 0;   // 1 = attack flow, 0 = verified normal, 2 = unverified (not scored)
};

// Splits one CSV line into a Record.
// Returns false for broken lines (wrong number of fields, empty IPs,
// text in number fields, port outside 0-65535, negative bytes, label not 0/1/2).
bool parseLine(const std::string& line, Record& rec);

#endif
