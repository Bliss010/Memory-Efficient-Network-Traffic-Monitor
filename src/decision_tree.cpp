#include "decision_tree.h"
#include <algorithm>
#include <cmath>
#include <fstream>
#include <sstream>

const char* FEATURE_NAMES[NUM_FEATURES] = {"flows", "new_connections", "bytes", "distinct_ports",
                                          "new_per_flow", "bytes_per_flow", "ports_per_flow"};

// Turns the four counts into the 7 features used by the tree.
void featuresFromCounts(double flows, double fresh, double bytes, double ports, float* x) {
    double f = flows > 0 ? flows : 1;
    x[0] = static_cast<float>(flows);
    x[1] = static_cast<float>(fresh);
    x[2] = static_cast<float>(bytes);
    x[3] = static_cast<float>(ports);
    x[4] = static_cast<float>(fresh / f);
    x[5] = static_cast<float>(bytes / f);
    x[6] = static_cast<float>(ports / f);
}

bool loadSamples(const std::string& path, const std::string& side, std::vector<Sample>& out, std::string& error) {
    std::ifstream in(path);
    if (!in) { error = "File not found: " + path; return false; }
    if (side != "exact" && side != "approx") { error = "side must be exact or approx"; return false; }
    std::string line;
    std::getline(in, line);   // header
    int offset = side == "exact" ? 3 : 7;   // column of the first count for this side
    while (std::getline(in, line)) {
        std::vector<std::string> f;
        std::stringstream ss(line);
        std::string item;
        while (std::getline(ss, item, ',')) f.push_back(item);
        if (f.size() < 11) continue;
        Sample s;
        try {
            s.window = std::stol(f[0]);
            s.ip = f[1];
            s.label = std::stoi(f[2]);
            if (s.label == 2) continue;      // unverified: not used for training or scoring
            featuresFromCounts(std::stod(f[offset]), std::stod(f[offset + 1]), std::stod(f[offset + 2]),
                         std::stod(f[offset + 3]), s.x);
        } catch (...) { continue; }
        out.push_back(s);
    }
    if (out.empty()) { error = "No samples in " + path; return false; }
    return true;
}

// Weighted Gini impurity of a node with weighted counts w0 (normal) and w1 (attack).
static double gini(double w0, double w1) {
    double t = w0 + w1;
    if (t <= 0) return 0;
    double p = w1 / t;
    return 2 * p * (1 - p);
}

static int build(DecisionTree& tree, const std::vector<Sample>& data, std::vector<int>& idx,
                 double weight1, int depth) {
    double w0 = 0, w1 = 0;
    for (int i : idx) (data[i].label ? w1 += weight1 : w0 += 1);
    TreeNode node;
    node.samples = static_cast<long>(idx.size());
    node.attackProbability = static_cast<float>(w0 + w1 > 0 ? w1 / (w0 + w1) : 0);
    int id = static_cast<int>(tree.nodes.size());
    tree.nodes.push_back(node);

    bool pure = (w0 == 0 || w1 == 0);
    if (depth >= tree.maxDepth || pure || static_cast<long>(idx.size()) < 2 * tree.minLeaf) return id;

    double parent = gini(w0, w1);
    double bestGain = 1e-9;
    int bestFeature = -1;
    float bestThreshold = 0;
    std::vector<std::pair<float, int>> order(idx.size());

    for (int f = 0; f < NUM_FEATURES; f++) {
        for (size_t k = 0; k < idx.size(); k++) order[k] = {data[idx[k]].x[f], data[idx[k]].label};
        std::sort(order.begin(), order.end());
        double l0 = 0, l1 = 0;
        for (size_t k = 0; k + 1 < order.size(); k++) {
            (order[k].second ? l1 += weight1 : l0 += 1);
            long leftCount = static_cast<long>(k + 1), rightCount = static_cast<long>(order.size() - k - 1);
            if (order[k].first == order[k + 1].first) continue;          // split only between different values
            if (leftCount < tree.minLeaf || rightCount < tree.minLeaf) continue;
            double r0 = w0 - l0, r1 = w1 - l1;
            double child = ((l0 + l1) * gini(l0, l1) + (r0 + r1) * gini(r0, r1)) / (w0 + w1);
            double gain = parent - child;
            if (gain > bestGain) {
                bestGain = gain;
                bestFeature = f;
                bestThreshold = (order[k].first + order[k + 1].first) / 2;
            }
        }
    }
    if (bestFeature < 0) return id;

    std::vector<int> leftIdx, rightIdx;
    for (int i : idx) (data[i].x[bestFeature] <= bestThreshold ? leftIdx : rightIdx).push_back(i);
    idx.clear();
    idx.shrink_to_fit();
    int left = build(tree, data, leftIdx, weight1, depth + 1);
    int right = build(tree, data, rightIdx, weight1, depth + 1);
    tree.nodes[id].feature = bestFeature;
    tree.nodes[id].threshold = bestThreshold;
    tree.nodes[id].left = left;
    tree.nodes[id].right = right;
    return id;
}

void trainTree(DecisionTree& tree, const std::vector<Sample>& data) {
    tree.nodes.clear();
    long n1 = 0;
    for (const Sample& s : data) n1 += s.label;
    long n0 = static_cast<long>(data.size()) - n1;
    double weight1 = n1 > 0 ? static_cast<double>(n0) / n1 : 1.0;   // full balance would be n0/n1
    if (weight1 > tree.maxWeight) weight1 = tree.maxWeight;          // capped to avoid flooding alerts
    std::vector<int> idx(data.size());
    for (size_t i = 0; i < data.size(); i++) idx[i] = static_cast<int>(i);
    build(tree, data, idx, weight1, 0);
}

int predict(const DecisionTree& tree, const Sample& s) {
    int n = 0;
    while (tree.nodes[n].feature >= 0)
        n = s.x[tree.nodes[n].feature] <= tree.nodes[n].threshold ? tree.nodes[n].left : tree.nodes[n].right;
    return tree.nodes[n].attackProbability >= tree.decision ? 1 : 0;
}

bool saveTree(const DecisionTree& tree, const std::string& path) {
    std::ofstream out(path);
    if (!out) return false;
    out << "side " << tree.side << "\ndecision " << tree.decision << "\nnodes " << tree.nodes.size() << "\n";
    for (const TreeNode& n : tree.nodes)
        out << n.feature << ' ' << n.threshold << ' ' << n.left << ' ' << n.right << ' '
            << n.attackProbability << ' ' << n.samples << "\n";
    return true;
}

bool loadTree(DecisionTree& tree, const std::string& path) {
    std::ifstream in(path);
    if (!in) return false;
    std::string word;
    size_t count = 0;
    in >> word >> tree.side >> word >> tree.decision >> word >> count;
    tree.nodes.assign(count, TreeNode());
    for (TreeNode& n : tree.nodes)
        in >> n.feature >> n.threshold >> n.left >> n.right >> n.attackProbability >> n.samples;
    return static_cast<bool>(in) && count > 0;
}

static void printNode(const DecisionTree& tree, int n, int depth, std::ostream& out) {
    std::string pad(depth * 2, ' ');
    const TreeNode& node = tree.nodes[n];
    if (node.feature < 0) {
        out << pad << "-> " << (node.attackProbability >= tree.decision ? "ATTACK" : "normal")
            << "  (" << node.samples << " samples)\n";
        return;
    }
    out << pad << "if " << FEATURE_NAMES[node.feature] << " <= " << node.threshold << ":\n";
    printNode(tree, node.left, depth + 1, out);
    out << pad << "else:\n";
    printNode(tree, node.right, depth + 1, out);
}

void printRules(const DecisionTree& tree, std::ostream& out) {
    if (!tree.nodes.empty()) printNode(tree, 0, 0, out);
}
