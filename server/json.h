#ifndef JSON_H
#define JSON_H

#include <sstream>
#include <string>

// A small JSON writer (our own code). Builds objects and arrays in order:
//   Json j; j.beginObject(); j.key("records").value(107251); j.endObject(); j.str();
class Json {
public:
    Json& beginObject();
    Json& endObject();
    Json& beginArray();
    Json& endArray();
    Json& key(const std::string& k);
    Json& value(const std::string& s);
    Json& value(const char* s);
    Json& value(double d);
    Json& value(long long n);
    Json& value(long n) { return value(static_cast<long long>(n)); }
    Json& value(int n) { return value(static_cast<long long>(n)); }
    Json& value(size_t n) { return value(static_cast<long long>(n)); }
    Json& value(bool b);
    Json& raw(const std::string& json);       // an already-encoded JSON value
    Json& null();
    std::string str() const { return out_.str(); }

    static std::string escape(const std::string& s);

private:
    std::ostringstream out_;
    bool needComma_ = false;
    void comma();
};

#endif
