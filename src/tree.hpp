#pragma once

#include "common.hpp"
#include "roblox.hpp"

namespace aether {

// The instance tree browser: the rows shown by the dashboard's second screen.
// Children are read only when a row is expanded, and a row's name and class are
// read once, when the row appears.
class InstanceTree {
public:
    struct Row {
        std::uintptr_t address = 0;
        int depth = 0;
        bool expanded = false;
        std::string name;
        std::string class_name;
    };

    struct Details {
        std::uintptr_t address = 0;
        std::string name;
        std::string class_name;
        bool has_position = false;
        float position[3] = {};
        bool has_size = false;
        float size[3] = {};
        bool has_color = false;
        float color[3] = {};
        bool has_health = false;
        float health = 0.0f;
        bool has_max_health = false;
        float max_health = 0.0f;
    };

    // Starts the tree at the game's DataModel with its direct children shown.
    void reset(const Game& game);

    void move_up();
    void move_down();
    // Enter: expands or collapses the selected row.
    void toggle(const Game& game);
    // Right: expands the selected row.
    void expand(const Game& game);
    // Left: collapses the selected row, or moves up to its parent.
    void collapse();

    // Reads the selected instance's details: name, class, address and the
    // properties that can be read, one small read each.
    void read_details(const Game& game);

    const std::vector<Row>& rows() const { return rows_; }
    std::size_t selected() const { return selected_; }
    const Details& details() const { return details_; }

private:
    void expand_row(const Game& game, std::size_t index);
    void collapse_row(std::size_t index);
    void read_label(const Game& game, Row& row);

    std::vector<Row> rows_;
    std::size_t selected_ = 0;
    Details details_{};
};

}  // namespace aether
