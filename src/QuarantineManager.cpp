#include "AntivirusSuite/QuarantineManager.hpp"

#include <algorithm>
#include <chrono>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <random>
#include <sstream>
#include <stdexcept>
#include <system_error>
#include <string>
#include <utility>

#include "AntivirusSuite/Crypto.hpp"

#ifdef _WIN32
#include <windows.h>
#else
#include <csignal>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;

namespace antivirus {
namespace {

std::string defaultRoot() {
#ifdef _WIN32
    if (const char *programData = std::getenv("PROGRAMDATA")) {
        return (fs::path(programData) / "ParanoidAntivirusSuite" / "quarantine").string();
    }
    if (const char *appData = std::getenv("APPDATA")) {
        return (fs::path(appData) / "ParanoidAntivirusSuite" / "quarantine").string();
    }
    if (const char *programData = std::getenv("PROGRAMDATA")) {
        return (fs::path(programData) / "ParanoidAntivirusSuite" / "quarantine").string();
    }
#else
    return "/var/lib/paranoid_av/quarantine";
#endif
    return (fs::temp_directory_path() / "ParanoidAntivirusSuite" / "quarantine").string();
}

std::string hexEncode(const std::string &value) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(value.size() * 2);
    for (unsigned char byte : value) {
        result.push_back(digits[byte >> 4]);
        result.push_back(digits[byte & 0x0f]);
    }
    return result;
}

std::string hexDecode(const std::string &value) {
    if (value.size() % 2 != 0) throw std::runtime_error("Invalid quarantine metadata");
    auto nibble = [](char ch) -> unsigned char {
        if (ch >= '0' && ch <= '9') return static_cast<unsigned char>(ch - '0');
        if (ch >= 'a' && ch <= 'f') return static_cast<unsigned char>(ch - 'a' + 10);
        if (ch >= 'A' && ch <= 'F') return static_cast<unsigned char>(ch - 'A' + 10);
        throw std::runtime_error("Invalid quarantine metadata");
    };
    std::string result;
    result.reserve(value.size() / 2);
    for (std::size_t i = 0; i < value.size(); i += 2) {
        result.push_back(static_cast<char>((nibble(value[i]) << 4) | nibble(value[i + 1])));
    }
    return result;
}

std::string makeId() {
    const auto ticks = std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    std::random_device random;
    std::ostringstream id;
    id << std::hex << ticks << random();
    return id.str();
}

fs::path metadataPath(const fs::path &root, const std::string &id) {
    if (id.empty() || !std::all_of(id.begin(), id.end(), [](unsigned char ch) {
            return std::isxdigit(ch) != 0;
        })) {
        throw std::runtime_error("Invalid quarantine entry id");
    }
    return root / (id + ".meta");
}

void moveFile(const fs::path &source, const fs::path &destination, const std::string &expectedHash) {
    std::error_code ec;
    fs::rename(source, destination, ec);
    if (!ec) {
        if (crypto::sha256File(destination.string()) == expectedHash) return;
        // A file may be replaced or modified between the caller's initial hash
        // and this move. Put it back when possible and never report it safely
        // quarantined or restored with a stale integrity record.
        std::error_code rollbackError;
        fs::rename(destination, source, rollbackError);
        throw std::runtime_error("File changed during transfer; the original location was " +
                                 std::string(rollbackError ? "not recoverable automatically" : "restored"));
    }

    ec.clear();
    if (!fs::copy_file(source, destination, fs::copy_options::none, ec) || ec) {
        throw std::runtime_error("Unable to move file across volumes: " + ec.message());
    }
    if (crypto::sha256File(destination.string()) != expectedHash) {
        fs::remove(destination, ec);
        throw std::runtime_error("File changed during quarantine transfer; original file was retained");
    }
    fs::remove(source, ec);
    if (ec) {
        std::error_code cleanupError;
        fs::remove(destination, cleanupError);
        throw std::runtime_error("Copied file but could not remove its source: " + ec.message());
    }
}

} // namespace

QuarantineManager::QuarantineManager(std::string quarantineRoot)
    : root(quarantineRoot.empty() ? defaultRoot() : quarantineRoot) {
    std::error_code ec;
    fs::create_directories(root, ec);
#ifdef _WIN32
    if (!ec && quarantineRoot.empty()) {
        const auto probePath = fs::path(root) / (makeId() + ".write-check");
        std::ofstream probe(probePath, std::ios::binary | std::ios::out | std::ios::trunc);
        if (probe) {
            probe.close();
            fs::remove(probePath, ec);
        } else {
            ec = std::make_error_code(std::errc::permission_denied);
        }
    }
    if (ec && quarantineRoot.empty()) {
        // A per-user desktop session may not be able to create the shared
        // ProgramData location. Preserve existing installations when writable,
        // and fall back to the current user's profile when it is not.
        if (const char *localAppData = std::getenv("LOCALAPPDATA")) {
            root = (fs::path(localAppData) / "ParanoidAntivirusSuite" / "quarantine").string();
            ec.clear();
            fs::create_directories(root, ec);
        }
    }
#endif
    if (ec) throw std::runtime_error("Unable to create quarantine directory: " + ec.message());
}

void QuarantineManager::setWhitelist(const std::vector<std::string> &paths) { whitelistPaths = paths; }

void QuarantineManager::setHashedWhitelist(const std::vector<std::pair<std::string, std::string>> &entries) {
    whitelistHashed = entries;
}

bool QuarantineManager::isWhitelisted(const std::string &path) const {
    std::error_code ec;
    const auto target = fs::weakly_canonical(fs::path(path), ec);
    if (ec) return false;
    for (const auto &entry : whitelistPaths) {
        ec.clear();
        if (target == fs::weakly_canonical(fs::path(entry), ec) && !ec) return true;
    }
    for (const auto &entry : whitelistHashed) {
        ec.clear();
        if (target == fs::weakly_canonical(fs::path(entry.first), ec) && !ec) {
            try {
                if (!entry.second.empty() && crypto::sha256File(target.string()) == entry.second) return true;
            } catch (...) { }
        }
    }
    return false;
}

std::string QuarantineManager::quarantineFile(const std::string &path, const std::string &reason) const {
    const fs::path source = fs::absolute(fs::path(path));
    std::error_code sourceError;
    if (fs::symlink_status(source, sourceError).type() != fs::file_type::regular || sourceError) {
        throw std::runtime_error("File not found or not a regular file: " + path);
    }
    if (isWhitelisted(source.string())) throw std::runtime_error("Target is whitelisted and will not be quarantined: " + source.string());

    const auto id = makeId();
    const auto destination = fs::path(root) / (id + ".quarantine");
    const auto meta = metadataPath(root, id);
    const auto hash = crypto::sha256File(source.string());
    if (hash.empty()) throw std::runtime_error("Unable to hash file before quarantine");
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    const auto timestamp = std::chrono::duration_cast<std::chrono::seconds>(now).count();
    moveFile(source, destination, hash);

    std::ofstream record(meta, std::ios::binary | std::ios::trunc);
    if (!record) {
        std::error_code ec;
        try { moveFile(destination, source, hash); } catch (...) { }
        throw std::runtime_error("Unable to save quarantine metadata");
    }
    record << hexEncode(source.string()) << '\t' << hexEncode(reason) << '\t' << hash << '\t' << timestamp << '\n';
    record.close();
    if (!record) {
        std::error_code ec;
        fs::remove(meta, ec);
        try { moveFile(destination, source, hash); } catch (...) { }
        throw std::runtime_error("Unable to save quarantine metadata");
    }
#ifndef _WIN32
    ::chmod(destination.c_str(), 0600);
    ::chmod(meta.c_str(), 0600);
#endif
    return destination.string();
}

std::vector<QuarantineEntry> QuarantineManager::listQuarantined() const {
    std::vector<QuarantineEntry> entries;
    std::error_code ec;
    for (const auto &item : fs::directory_iterator(root, ec)) {
        if (ec) break;
        if (item.path().extension() != ".meta") continue;
        std::error_code metadataError;
        if (fs::symlink_status(item.path(), metadataError).type() != fs::file_type::regular || metadataError) continue;
        QuarantineEntry entry;
        entry.id = item.path().stem().string();
        std::ifstream record(item.path(), std::ios::binary);
        std::string original, reason, timestamp;
        if (!std::getline(record, original, '\t') || !std::getline(record, reason, '\t') ||
            !std::getline(record, entry.sha256, '\t') || !std::getline(record, timestamp)) continue;
        try {
            entry.originalPath = hexDecode(original);
            entry.reason = hexDecode(reason);
            entry.quarantinedAt = timestamp;
            entry.quarantinedPath = (fs::path(root) / (entry.id + ".quarantine")).string();
            // A quarantine payload must remain an ordinary file. is_regular_file(path)
            // follows symlinks, which could make a substituted link appear to be
            // the original quarantined object and later restore that link.
            std::error_code payloadError;
            const auto payloadType = fs::symlink_status(entry.quarantinedPath, payloadError).type();
            if (!payloadError && payloadType == fs::file_type::regular) {
                entries.push_back(std::move(entry));
            }
        } catch (...) { }
    }
    std::sort(entries.begin(), entries.end(), [](const auto &a, const auto &b) { return a.quarantinedAt > b.quarantinedAt; });
    return entries;
}

std::string QuarantineManager::restoreFile(const std::string &id) const {
    const auto meta = metadataPath(root, id);
    const auto entries = listQuarantined();
    const auto found = std::find_if(entries.begin(), entries.end(), [&](const auto &entry) { return entry.id == id; });
    if (found == entries.end()) throw std::runtime_error("Quarantine entry not found: " + id);
    std::error_code payloadError;
    if (fs::symlink_status(found->quarantinedPath, payloadError).type() != fs::file_type::regular || payloadError) {
        throw std::runtime_error("Restore refused because the quarantined payload is not a regular file");
    }
    const auto currentHash = crypto::sha256File(found->quarantinedPath);
    if (currentHash.empty() || currentHash != found->sha256) {
        throw std::runtime_error("Restore refused because the quarantined file no longer matches its recorded SHA-256 hash");
    }
    const fs::path destination(found->originalPath);
    if (fs::exists(destination)) throw std::runtime_error("Restore refused because the original path already exists: " + destination.string());
    std::error_code ec;
    fs::create_directories(destination.parent_path(), ec);
    if (ec) throw std::runtime_error("Unable to recreate original directory: " + ec.message());
    moveFile(found->quarantinedPath, destination, found->sha256);
    fs::remove(meta, ec);
    return destination.string();
}

bool QuarantineManager::permanentlyDelete(const std::string &id) const {
    const auto meta = metadataPath(root, id);
    const auto payload = fs::path(root) / (id + ".quarantine");
    std::error_code ec;
    if (!fs::exists(meta) || !fs::exists(payload)) return false;
    fs::remove(payload, ec);
    if (ec) return false;
    fs::remove(meta, ec);
    return !ec;
}

bool QuarantineManager::terminateProcess(int pid, bool force) const {
#ifdef _WIN32
    HANDLE process = OpenProcess(PROCESS_TERMINATE, FALSE, static_cast<DWORD>(pid));
    if (!process) return false;
    const BOOL terminated = TerminateProcess(process, force ? 1 : 0);
    CloseHandle(process);
    return terminated == TRUE;
#else
    return ::kill(pid, force ? SIGKILL : SIGTERM) == 0;
#endif
}

} // namespace antivirus
