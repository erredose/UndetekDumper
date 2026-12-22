#include <iostream>
#include <fstream>
#include <vector>
#include <filesystem>
#include <cstdint>
#define NOMINMAX
#include <Windows.h>

// C:\Users\RRR\Desktop\undetek-v11.02\undetek-v11.02.exe

size_t GetEmbeddedPeSize(const std::vector<uint8_t>& fileBuffer, size_t addr)
{
        if (addr + sizeof(IMAGE_DOS_HEADER) > fileBuffer.size())
        {
                std::cerr << "Offset too close to end of file for a DOS header.\n";
                return 0;
        }

        const uint8_t* base = fileBuffer.data() + addr;

        auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        {
                std::cerr << "No MZ signature at given offset.\n";
                return 0;
        }

        size_t ntOffset = addr + dos->e_lfanew;
        if (ntOffset + sizeof(IMAGE_NT_HEADERS) > fileBuffer.size())
        {
                std::cerr << "NT header offset out of bounds.\n";
                return 0;
        }

        auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(fileBuffer.data() + ntOffset);
        if (nt->Signature != IMAGE_NT_SIGNATURE)
        {
                std::cerr << "No PE signature found.\n";
                return 0;
        }

        const IMAGE_SECTION_HEADER* sectionTable = IMAGE_FIRST_SECTION(nt);
        size_t sectionTableOffset = reinterpret_cast<const uint8_t*>(sectionTable) - fileBuffer.data();

        size_t numSections = nt->FileHeader.NumberOfSections;
        size_t neededForSections = sectionTableOffset + numSections * sizeof(IMAGE_SECTION_HEADER);

        if (neededForSections > fileBuffer.size())
        {
                std::cerr << "Section table out of bounds.\n";
                return 0;
        }

        // Raw size on disk = max(PointerToRawData + SizeOfRawData) across sections,
        // falling back to SizeOfHeaders if there are no usable sections.
        size_t maxEnd = 0;
        for (size_t i = 0; i < numSections; ++i)
        {
                const IMAGE_SECTION_HEADER& sh = sectionTable[i];

                if (sh.SizeOfRawData == 0)
                        continue;

                size_t end = static_cast<size_t>(sh.PointerToRawData) + sh.SizeOfRawData;
                if (end > maxEnd)
                        maxEnd = end;
        }

        if (maxEnd == 0)
                maxEnd = nt->OptionalHeader.SizeOfHeaders;

        if (maxEnd == 0)
        {
                std::cerr << "Could not determine size from sections.\n";
                return 0;
        }

        // Clamp to what's actually left in the outer file.
        size_t available = fileBuffer.size() - addr;
        if (maxEnd > available)
        {
                std::cerr << "Computed size exceeds remaining file data; clamping.\n";
                maxEnd = available;
        }

        return maxEnd;
}

bool DumpEmbeddedDll(const std::vector<uint8_t>& fileBuffer, size_t addr, const std::filesystem::path& outPath)
{
        size_t dllSize = GetEmbeddedPeSize(fileBuffer, addr);
        if (dllSize == 0)
                return false;

        std::ofstream out(outPath, std::ios::binary);
        if (!out)
        {
                std::cerr << "Failed to open output file: " << outPath << "\n";
                return false;
        }

        out.write(reinterpret_cast<const char*>(fileBuffer.data() + addr), static_cast<std::streamsize>(dllSize));
        if (!out)
        {
                std::cerr << "Failed to write output file.\n";
                return false;
        }

        std::cout << "Extracted " << dllSize << " bytes to " << outPath << "\n";
        return true;
}

int main()
{
        namespace fs = std::filesystem;

        std::cout << "Input path to undetek.exe\n";

        fs::path path;
        std::cin >> path;

        std::cout << path << "\n";

        std::cout << "Input current embedded dll offset.\n";

        ptrdiff_t offset;
        std::cin >> offset;

        std::cout << offset << "\n";

        if (offset < 0)
        {
                std::cerr << "Offset must be non-negative.\n";
                std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
                std::cin.get();
                return 1;
        }

        std::ifstream in(path, std::ios::binary | std::ios::ate);
        if (!in)
        {
                std::cerr << "Failed to open input file: " << path << "\n";
                std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
                std::cin.get();
                return 1;
        }

        std::streamsize size = in.tellg();
        in.seekg(0, std::ios::beg);

        std::vector<uint8_t> fileBuffer(static_cast<size_t>(size));
        if (!in.read(reinterpret_cast<char*>(fileBuffer.data()), size))
        {
                std::cerr << "Failed to read input file.\n";
                std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
                std::cin.get();
                return 1;
        }

        if (static_cast<size_t>(offset) >= fileBuffer.size())
        {
                std::cerr << "Offset is beyond end of file.\n";
                std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
                std::cin.get();
                return 1;
        }

        fs::path outPath = path.stem().string() + "_extracted.dll";
        DumpEmbeddedDll(fileBuffer, static_cast<size_t>(offset), outPath);

        std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
        std::cin.get();
        return 0;
}