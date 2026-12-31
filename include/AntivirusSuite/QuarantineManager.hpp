#pragma once

#include <string>
#include <utility>
#include <vector>

namespace antivirus {

struct QuarantineEntry {
    std::string id;
    std::string originalPath;
    std::string quarantinedPath;
    std::string reason;
    std::string sha256;
    std::string quarantinedAt;
};

class QuarantineManager {
  public:
    explicit QuarantineManager(std::string quarantineRoot = {});

    std::string quarantineFile(const std::string &path, const std::string &reason = "Manual quarantine") const;
    std::vector<QuarantineEntry> listQuarantined() const;
    std::string restoreFile(const std::string &id) const;
    bool permanentlyDelete(const std::string &id) const;
    bool terminateProcess(int pid, bool force = false) const;
    void setWhitelist(const std::vector<std::string> &paths);
    void setHashedWhitelist(const std::vector<std::pair<std::string, std::string>> &entries);
    bool isWhitelisted(const std::string &path) const;

  private:
    std::string root;
    std::vector<std::string> whitelistPaths;
    std::vector<std::pair<std::string, std::string>> whitelistHashed;
};

} // namespace antivirus
