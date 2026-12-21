#include "tree.hpp"

namespace aether {
namespace {

// Keeps the tree from opening a huge number of rows at once.
constexpr std::size_t kMaxRows = 4096;

}  // namespace

void InstanceTree::read_label(const Game& game, Row& row) {
    row.name.clear();
    row.class_name.clear();
    if (row.address == 0) return;
    game.name_of(row.address, row.name);
    game.class_of(row.address, row.class_name);
}

void InstanceTree::reset(const Game& game) {
    rows_.clear();
    selected_ = 0;
    details_ = {};

    Row root;
    root.address = game.data_model();
    root.depth = 0;
    read_label(game, root);
    rows_.push_back(root);
    expand_row(game, 0);
    read_details(game);
}

void InstanceTree::expand_row(const Game& game, std::size_t index) {
    if (index >= rows_.size() || rows_[index].expanded) return;
    std::vector<std::uintptr_t> children;
    if (!game.children_of(rows_[index].address, children)) return;

    rows_[index].expanded = true;
    if (children.empty() || rows_.size() >= kMaxRows) return;

    const std::size_t room = kMaxRows - rows_.size();
    const std::size_t take = children.size() < room ? children.size() : room;
    const int depth = rows_[index].depth + 1;

    std::vector<Row> added;
    added.reserve(take);
    for (std::size_t i = 0; i < take; ++i) {
        Row row;
        row.address = children[i];
        row.depth = depth;
        read_label(game, row);
        added.push_back(std::move(row));
    }
    rows_.insert(rows_.begin() + static_cast<std::ptrdiff_t>(index) + 1, added.begin(),
                 added.end());
}

void InstanceTree::collapse_row(std::size_t index) {
    if (index >= rows_.size() || !rows_[index].expanded) return;
    const int depth = rows_[index].depth;
    std::size_t end = index + 1;
    while (end < rows_.size() && rows_[end].depth > depth) ++end;
    rows_.erase(rows_.begin() + static_cast<std::ptrdiff_t>(index) + 1,
                rows_.begin() + static_cast<std::ptrdiff_t>(end));
    rows_[index].expanded = false;
    if (selected_ >= rows_.size()) selected_ = rows_.size() - 1;
}

void InstanceTree::move_up() {
    if (selected_ > 0) --selected_;
}

void InstanceTree::move_down() {
    if (selected_ + 1 < rows_.size()) ++selected_;
}

void InstanceTree::toggle(const Game& game) {
    if (selected_ >= rows_.size()) return;
    if (rows_[selected_].expanded) {
        collapse_row(selected_);
    } else {
        expand_row(game, selected_);
    }
}

void InstanceTree::expand(const Game& game) {
    if (selected_ >= rows_.size()) return;
    if (!rows_[selected_].expanded) expand_row(game, selected_);
}

void InstanceTree::collapse() {
    if (selected_ >= rows_.size()) return;
    if (rows_[selected_].expanded) {
        collapse_row(selected_);
        return;
    }
    // Not expanded: move up to the parent row.
    const int depth = rows_[selected_].depth;
    if (depth == 0) return;
    for (std::size_t j = selected_; j-- > 0;) {
        if (rows_[j].depth == depth - 1) {
            selected_ = j;
            return;
        }
    }
}

void InstanceTree::read_details(const Game& game) {
    details_ = {};
    if (selected_ >= rows_.size()) return;
    const Row& row = rows_[selected_];
    details_.address = row.address;
    details_.name = row.name;
    details_.class_name = row.class_name;
    if (row.address == 0) return;

    details_.has_position = game.position_of(row.address, details_.position);
    details_.has_size = game.size_of(row.address, details_.size);
    details_.has_color = game.color_of(row.address, details_.color);
    details_.has_health = game.health_of(row.address, details_.health);
    details_.has_max_health = game.max_health_of(row.address, details_.max_health);
}

}  // namespace aether
