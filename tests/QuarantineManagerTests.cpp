#include "AntivirusSuite/QuarantineManager.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>

namespace fs = std::filesystem;

namespace {

void expect(bool condition, const std::string &message) {
    if (!condition) throw std::runtime_error(message);
}

void writeFile(const fs::path &path, const std::string &contents) {
    fs::create_directories(path.parent_path());
    std::ofstream output(path, std::ios::binary);
    output << contents;
    if (!output) throw std::runtime_error("Unable to write test file: " + path.string());
}

struct TempDirectory {
    fs::path path = fs::temp_directory_path() / ("paranoid-quarantine-test-" + std::to_string(
        std::chrono::steady_clock::now().time_since_epoch().count()));
    TempDirectory() { fs::create_directories(path); }
    ~TempDirectory() { std::error_code ec; fs::remove_all(path, ec); }
};

} // namespace

int main() {
    try {
        TempDirectory temp;
        const fs::path root = temp.path / "quarantine";
        antivirus::QuarantineManager manager(root.string());

        const fs::path source = temp.path / "sample.bin";
        writeFile(source, "sample payload");
        const auto quarantinedPath = manager.quarantineFile(source.string(), "test detection");
        auto entries = manager.listQuarantined();
        expect(entries.size() == 1, "A quarantined regular file should be listed.");
        expect(entries.front().reason == "test detection", "Quarantine reason should be retained.");
        expect(!fs::exists(source), "Quarantine should remove the original file.");

        const auto restored = manager.restoreFile(entries.front().id);
        expect(fs::path(restored) == source, "Restore should return the original path.");
        expect(fs::is_regular_file(source), "Restore should recreate the original regular file.");
        expect(manager.listQuarantined().empty(), "A restored entry should be removed from the quarantine list.");

        writeFile(source, "another payload");
        const auto secondPayload = manager.quarantineFile(source.string(), "link substitution test");
        const auto secondEntries = manager.listQuarantined();
        expect(secondEntries.size() == 1, "The second quarantined file should be listed.");

        const fs::path decoy = temp.path / "decoy.bin";
        writeFile(decoy, "another payload");
        std::error_code linkError;
        fs::remove(secondPayload, linkError);
        expect(!linkError, "Test must remove the original quarantine payload before substitution.");
        fs::create_symlink(decoy, secondPayload, linkError);
        if (!linkError) {
            expect(manager.listQuarantined().empty(), "A symlink substituted for a payload must not be listed.");
            bool restoreRejected = false;
            try { (void)manager.restoreFile(secondEntries.front().id); }
            catch (const std::runtime_error &) { restoreRejected = true; }
            expect(restoreRejected, "Restore must reject a symlink substituted for a quarantined payload.");
            expect(!fs::exists(source), "Rejected symlink restore must not recreate the original path.");
        } else {
            std::cout << "Symlink substitution subcase skipped: " << linkError.message() << '\n';
        }
        std::error_code cleanupError;
        fs::remove(secondPayload, cleanupError);
        cleanupError.clear();
        fs::remove(root / (secondEntries.front().id + ".meta"), cleanupError);

        writeFile(source, "metadata link payload");
        const auto thirdPayload = manager.quarantineFile(source.string(), "metadata link test");
        const auto thirdEntries = manager.listQuarantined();
        expect(thirdEntries.size() == 1, "The metadata link test entry should be listed before substitution.");
        const fs::path metadataPath = root / (thirdEntries.front().id + ".meta");
        const fs::path savedMetadata = temp.path / "saved-metadata.bin";
        fs::rename(metadataPath, savedMetadata);
        linkError.clear();
        fs::create_symlink(savedMetadata, metadataPath, linkError);
        if (!linkError) {
            expect(manager.listQuarantined().empty(), "A symlink substituted for quarantine metadata must not be followed.");
            bool restoreRejected = false;
            try { (void)manager.restoreFile(thirdEntries.front().id); }
            catch (const std::runtime_error &) { restoreRejected = true; }
            expect(restoreRejected, "Restore must reject symlink-substituted quarantine metadata.");
            expect(fs::exists(thirdPayload), "Rejected metadata link restore must leave the quarantined payload untouched.");
        } else {
            std::cout << "Metadata symlink subcase skipped: " << linkError.message() << '\n';
        }

        std::cout << "Quarantine restore and payload type checks passed.\n";
        return 0;
    } catch (const std::exception &error) {
        std::cerr << "QuarantineManagerTests failed: " << error.what() << '\n';
        return 1;
    }
}
