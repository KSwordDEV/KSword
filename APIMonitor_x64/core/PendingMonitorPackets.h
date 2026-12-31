#pragma once

#include "../WinApiMonitorProtocol.h"
#include "../hook/HookEngine.h"
#include <array>
#include <cstddef>
#include <cstring>
#include <limits>
#include <new>
#include <type_traits>

namespace apimon
{
    // One externally serialized FIFO. Keep the instance in static/heap storage,
    // not on a hook thread's stack. Allocator context must outlive the queue.
    class PendingMonitorPackets final
    {
    public:
        using Packet = ks::winapi_monitor::ApiMonitorEventPacket;
        static constexpr std::size_t InitialCapacity = 4096;
        static constexpr std::size_t ControlReserve = 64;
        static constexpr std::size_t GrowthBlockPackets = 256;
        struct Allocator
        {
            // Return aligned storage (MEMORY_ALLOCATION_ALIGNMENT) or nullptr.
            // Both callbacks are invoked only inside a leaf internal bypass.
            void* context;
            void* (*allocate)(void* context, std::size_t bytes) noexcept;
            void (*release)(void* context, void* allocation) noexcept;
        };

        PendingMonitorPackets() noexcept : PendingMonitorPackets(Allocator{nullptr, HeapAllocate, HeapRelease}) {}
        explicit PendingMonitorPackets(Allocator allocator) noexcept : allocator_(allocator) { ResetInline(); }
        ~PendingMonitorPackets() noexcept { Clear(); }
        PendingMonitorPackets(const PendingMonitorPackets&) = delete;
        PendingMonitorPackets& operator=(const PendingMonitorPackets&) = delete;
        PendingMonitorPackets(PendingMonitorPackets&&) = delete;
        PendingMonitorPackets& operator=(PendingMonitorPackets&&) = delete;

        bool TryPush(const Packet& packet, bool internal) noexcept
        {
            if (size_ == (std::numeric_limits<std::size_t>::max)()) return false;
            Node* node = TakeOrdinary();
            // Only actual allocation failure permits use of the preallocated
            // reserve. Ordinary packets can never borrow these nodes.
            if (!node && internal && controlFree_)
            {
                node = controlFree_;
                controlFree_ = node->next;
            }
            if (!node) return false;
            Copy(node->packet, packet);
            node->next = nullptr;
            if (tail_) tail_->next = node;
            else head_ = node;
            tail_ = node;
            ++size_;
            return true;
        }

        bool TryPop(Packet& packet) noexcept
        {
            if (!head_) return false;
            Node* node = head_;
            Copy(packet, node->packet);
            head_ = node->next;
            if (!head_) tail_ = nullptr;
            --size_;
            Recycle(node);
            return true;
        }

        std::size_t Size() const noexcept { return size_; }
        bool Empty() const noexcept { return size_ == 0; }
        // Lock-scoped inspection only; invalid after a mutation of this queue.
        const Packet* Front() const noexcept { return head_ ? &head_->packet : nullptr; }

        void Clear() noexcept
        {
            head_ = tail_ = nullptr;
            size_ = 0;
            while (blocks_)
            {
                Block* block = blocks_;
                RemoveAvailable(block);
                blocks_ = block->allNext;
                if (blocks_) blocks_->allPrevious = nullptr;
                block->allNext = block->allPrevious = nullptr;
                Destroy(block);
            }
            ResetInline();
        }

    private:
        struct Block;
        struct Node
        {
            Packet packet{};
            Node* next = nullptr;
            Block* owner = nullptr;
            bool control = false;
        };
        struct Block
        {
            Block* allNext = nullptr;
            Block* allPrevious = nullptr;
            Block* availableNext = nullptr;
            Block* availablePrevious = nullptr;
            Node* free = nullptr;
            std::size_t used = 0;
            bool available = false;
            std::array<Node, GrowthBlockPackets> nodes{};
        };
        static_assert(std::is_trivially_copyable_v<Packet>);
        static_assert(std::is_nothrow_default_constructible_v<Block>);
        static_assert(alignof(Block) <= MEMORY_ALLOCATION_ALIGNMENT);

        static void* HeapAllocate(void*, std::size_t bytes) noexcept { return ::HeapAlloc(::GetProcessHeap(), 0, bytes); }
        static void HeapRelease(void*, void* allocation) noexcept { (void)::HeapFree(::GetProcessHeap(), 0, allocation); }
        static void Copy(Packet& destination, const Packet& source) noexcept
        {
            const ScopedInlineHookInternalBypass bypass;
            std::memcpy(&destination, &source, sizeof(Packet));
        }
        void ResetInline() noexcept
        {
            inlineFree_ = nullptr;
            for (auto& node : inline_)
            {
                node.owner = nullptr;
                node.control = false;
                node.next = inlineFree_;
                inlineFree_ = &node;
            }
            controlFree_ = nullptr;
            for (auto& node : control_)
            {
                node.owner = nullptr;
                node.control = true;
                node.next = controlFree_;
                controlFree_ = &node;
            }
        }
        void MakeAvailable(Block* block) noexcept
        {
            block->availablePrevious = nullptr;
            block->availableNext = available_;
            if (available_) available_->availablePrevious = block;
            available_ = block;
            block->available = true;
        }
        void RemoveAvailable(Block* block) noexcept
        {
            if (!block->available) return;
            if (block->availablePrevious) block->availablePrevious->availableNext = block->availableNext;
            else available_ = block->availableNext;
            if (block->availableNext) block->availableNext->availablePrevious = block->availablePrevious;
            block->availableNext = block->availablePrevious = nullptr;
            block->available = false;
        }
        Block* Grow() noexcept
        {
            if (!allocator_.allocate || !allocator_.release) return nullptr;
            const ScopedInlineHookInternalBypass bypass;
            void* allocation = allocator_.allocate(allocator_.context, sizeof(Block));
            if (!allocation) return nullptr;
            auto* block = ::new (allocation) Block{};
            for (auto& node : block->nodes)
            {
                node.owner = block;
                node.next = block->free;
                block->free = &node;
            }
            block->allNext = blocks_;
            if (blocks_) blocks_->allPrevious = block;
            blocks_ = block;
            MakeAvailable(block);
            return block;
        }
        Node* TakeOrdinary() noexcept
        {
            if (inlineFree_)
            {
                Node* node = inlineFree_;
                inlineFree_ = node->next;
                return node;
            }
            if (!available_ && !Grow()) return nullptr;
            Block* block = available_;
            Node* node = block->free;
            block->free = node->next;
            ++block->used;
            if (!block->free) RemoveAvailable(block);
            return node;
        }
        void Destroy(Block* block) noexcept
        {
            const ScopedInlineHookInternalBypass bypass;
            block->~Block();
            allocator_.release(allocator_.context, block);
        }
        void Recycle(Node* node) noexcept
        {
            Block* block = node->owner;
            if (!block)
            {
                Node*& free = node->control ? controlFree_ : inlineFree_;
                node->next = free;
                free = node;
                return;
            }
            const bool wasFull = block->used == GrowthBlockPackets;
            node->next = block->free;
            block->free = node;
            if (--block->used == 0)
            {
                // No free-node pointer escapes its block. Remove both external
                // block links before destroying the last-live-node allocation.
                RemoveAvailable(block);
                if (block->allPrevious) block->allPrevious->allNext = block->allNext;
                else blocks_ = block->allNext;
                if (block->allNext) block->allNext->allPrevious = block->allPrevious;
                Destroy(block);
            }
            else if (wasFull) MakeAvailable(block);
        }

        Allocator allocator_;
        std::array<Node, InitialCapacity - ControlReserve> inline_{};
        std::array<Node, ControlReserve> control_{};
        Node* inlineFree_ = nullptr;
        Node* controlFree_ = nullptr;
        Node* head_ = nullptr;
        Node* tail_ = nullptr;
        Block* blocks_ = nullptr;
        Block* available_ = nullptr;
        std::size_t size_ = 0;
    };
}
