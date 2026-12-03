#ifndef DECISION_TREE_H
#define DECISION_TREE_H

#include <iostream>
#include <string>
#include <vector>

// A small decision tree (CART) written from scratch, the "little ML" part.
// It learns "attack device in this window: yes/no" from per-window features that
// come from either the exact structures or the sketches (Count-Min + Bloom filter).
const int NUM_FEATURES = 7;
extern const char* FEATURE_NAMES[NUM_FEATURES];

struct Sample {
    float x[NUM_FEATURES];
    int label;          // 1 = device sent attack flows in this window
    long window;
    std::string ip;
};

struct TreeNode {
    int feature = -1;   // -1 means leaf
    float threshold = 0;
    int left = -1, right = -1;
    float attackProbability = 0;   // weighted share of attack samples in this node
    long samples = 0;
};

struct DecisionTree {
    std::vector<TreeNode> nodes;
    std::string side;   // "exact" or "approx": which features it was trained on
    int maxDepth = 6;
    long minLeaf = 20;
    double maxWeight = 10;      // cap on the extra weight given to attack samples
    float decision = 0.5f;      // alert when the leaf's attack probability is at least this
};

// Turns one device's window counts into the tree's 7 features.
void featuresFromCounts(double flows, double fresh, double bytes, double ports, float* x);

// Reads a features CSV (made by "monitor features") and builds samples from one side.
// Rows with label 2 (unverified background traffic) are skipped.
bool loadSamples(const std::string& path, const std::string& side, std::vector<Sample>& out, std::string& error);

// Trains with weighted Gini impurity. Attack samples get a higher weight so the
// tree does not ignore them (attacks are a small share of all device-windows).
void trainTree(DecisionTree& tree, const std::vector<Sample>& data);

int predict(const DecisionTree& tree, const Sample& s);

bool saveTree(const DecisionTree& tree, const std::string& path);
bool loadTree(DecisionTree& tree, const std::string& path);

// Prints the tree as readable if/else rules.
void printRules(const DecisionTree& tree, std::ostream& out);

#endif
